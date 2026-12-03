package sink

import (
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// GorPayloadSeparator ends every gor record: the payload's own trailing newline, the
// three monkeys, and a newline (goreplay's protocol.go payloadSeparator).
const GorPayloadSeparator = "\n🐵🙈🙉\n"

// Gor is the goreplay record format: a "1" (request) record per Request, readable by
// goreplay's --input-file and --input-tcp.
//
//	1 <24 hex id> <Started, unix ns> 0\n<HTTP/1.1 request>\n🐵🙈🙉\n
type Gor struct{}

func init() { RegisterEncoder(Gor{}) }

// Name implements Encoder.
func (Gor) Name() string { return "gor" }

// Encode implements Encoder. gor records carry HTTP only: any other kind is an
// error wrapping ErrUnsupportedRecord.
func (Gor) Encode(rec record.Record) ([]byte, error) {
	r, ok := rec.(*record.Request)
	if !ok {
		return nil, fmt.Errorf("%w: gor encodes http only, got %q", ErrUnsupportedRecord, rec.Kind())
	}
	b := make([]byte, 0, 64+httpTextSize(r)+len(GorPayloadSeparator))
	b = append(b, "1 "...)
	b = hex.AppendEncode(b, r.ID[:])
	b = append(b, ' ')
	b = strconv.AppendInt(b, r.Started.UnixNano(), 10)
	b = append(b, " 0\n"...)
	b = AppendHTTP1(b, r)
	b = append(b, GorPayloadSeparator...)
	return b, nil
}

// AppendHTTP1 appends r as an HTTP/1.1 request to dst: the request line, a Host
// header from Authority (if any), Headers in order, a Content-Length recomputed from
// Body (when Body is non-empty or the method is POST or PUT), a blank line and Body.
func AppendHTTP1(dst []byte, r *record.Request) []byte {
	dst = append(dst, r.Method...)
	dst = append(dst, ' ')
	dst = append(dst, r.Path...)
	dst = append(dst, " HTTP/1.1\r\n"...)
	if r.Authority != "" {
		dst = append(dst, "Host: "...)
		dst = append(dst, r.Authority...)
		dst = append(dst, "\r\n"...)
	}
	for _, h := range r.Headers {
		dst = append(dst, h.Name...)
		dst = append(dst, ": "...)
		dst = append(dst, h.Value...)
		dst = append(dst, "\r\n"...)
	}
	if len(r.Body) > 0 || r.Method == "POST" || r.Method == "PUT" {
		dst = append(dst, "Content-Length: "...)
		dst = strconv.AppendInt(dst, int64(len(r.Body)), 10)
		dst = append(dst, "\r\n"...)
	}
	dst = append(dst, "\r\n"...)
	return append(dst, r.Body...)
}

// httpTextSize is about how many bytes AppendHTTP1 appends for r.
func httpTextSize(r *record.Request) int {
	n := len(r.Method) + len(r.Path) + len(r.Authority) + len(r.Body) + 64
	for _, h := range r.Headers {
		n += len(h.Name) + len(h.Value) + 4
	}
	return n
}
