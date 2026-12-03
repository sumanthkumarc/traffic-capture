package sink

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// JSONL is one compact JSON object per line, for k6 and general tooling. Every line
// starts with the same envelope, from r.Meta() and r.Kind():
//
//	{"ts":"<RFC3339Nano, UTC>","ts_ns":<unix ns>,"id":"<24 hex>","kind":"http","source":"tls","proto":"h2","conn":"<conn>", ...}
//
// A *record.Request continues with its HTTP fields, in this order:
//
//	"stream":7,"method":"POST","path":"/pkg.Svc/Method","authority":"host:443",
//	"headers":[["content-type","application/grpc"],...],"body":"...",
//	"body_encoding":"utf8|base64","body_len":123,"hdr_unknown":false,
//	"grpc":{"service":"pkg.Svc","method":"Method","encoding":"gzip"}
//
// headers are [name, value] pairs in wire order, duplicates kept. body_len is the raw
// body length. grpc is present only when content-type starts with application/grpc;
// its encoding only when there is a grpc-encoding header. A Request carrying any
// record.CredentialHeaders header (authorization, proxy-authorization,
// x-amz-security-token; any case) is refused with an error naming the header, never
// its value: the adapter strips them, and this check keeps an adapter bug from leaking
// a credential through this format.
//
// Any other kind continues with one field, "data", holding encoding/json.Marshal of
// the record, so a new record kind needs no change here (one that wants a particular
// shape implements json.Marshaler).
//
// Strings are JSON-escaped, U+2028 and U+2029 included, so a line never holds a raw
// newline; invalid UTF-8 in a string becomes U+FFFD.
type JSONL struct {
	// Body selects how a Request body is rendered: "auto" (or ""), "utf8" or
	// "base64". auto is utf8 when the body is valid UTF-8 with no C0 control byte
	// other than \t, \n and \r, else base64; utf8 always escapes the bytes as a JSON
	// string (invalid UTF-8 becomes U+FFFD, so it is lossy for binary); base64 is
	// standard, padded base64 of the raw body. OpenAll sets it from
	// Options.JSONLBody.
	Body string
}

func init() { RegisterEncoder(JSONL{}) }

// JSONL body modes.
const (
	jsonlBodyAuto   = "auto"
	jsonlBodyUTF8   = "utf8"
	jsonlBodyBase64 = "base64"
)

// Name implements Encoder.
func (JSONL) Name() string { return "jsonl" }

// withOptions implements optionsEncoder: the body mode comes from Options.JSONLBody.
func (JSONL) withOptions(opts Options) (Encoder, error) {
	if _, err := jsonlBodyMode(opts.JSONLBody); err != nil {
		return nil, err
	}
	return JSONL{Body: opts.JSONLBody}, nil
}

func jsonlBodyMode(m string) (string, error) {
	switch m {
	case "", jsonlBodyAuto:
		return jsonlBodyAuto, nil
	case jsonlBodyUTF8, jsonlBodyBase64:
		return m, nil
	}
	return "", fmt.Errorf("sink jsonl: body mode %q must be one of auto, utf8, base64", m)
}

// errJSONLCredential is the error for a Request carrying a credential header: it names
// the header (lowercase, one of record.CredentialHeaders), never the value.
func errJSONLCredential(name string) error {
	return fmt.Errorf("sink jsonl: request carries a %s header; refusing to encode it", strings.ToLower(name))
}

// Encode implements Encoder. It encodes every record kind.
func (j JSONL) Encode(rec record.Record) ([]byte, error) {
	mode, err := jsonlBodyMode(j.Body)
	if err != nil {
		return nil, err
	}
	if r, ok := rec.(*record.Request); ok {
		return encodeJSONLRequest(r, mode)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("sink jsonl: encoding a %q record: %w", rec.Kind(), err)
	}
	b := make([]byte, 0, 192+len(rec.Meta().Conn)+len(data))
	b = appendJSONLEnvelope(b, rec)
	b = append(b, `,"data":`...)
	b = append(b, data...)
	return append(b, "}\n"...), nil
}

func encodeJSONLRequest(r *record.Request, mode string) ([]byte, error) {
	var contentType, grpcEncoding string
	var haveCT, haveEnc bool
	for _, h := range r.Headers {
		switch {
		case record.IsCredentialHeader(h.Name):
			return nil, errJSONLCredential(h.Name)
		case !haveCT && strings.EqualFold(h.Name, "content-type"):
			contentType, haveCT = h.Value, true
		case !haveEnc && strings.EqualFold(h.Name, "grpc-encoding"):
			grpcEncoding, haveEnc = h.Value, true
		}
	}
	if mode == jsonlBodyAuto {
		mode = jsonlBodyBase64
		if isText(r.Body) {
			mode = jsonlBodyUTF8
		}
	}

	size := 256 + len(r.Conn) + httpTextSize(r)
	if mode == jsonlBodyBase64 {
		size += base64.StdEncoding.EncodedLen(len(r.Body)) - len(r.Body)
	}
	b := make([]byte, 0, size)
	b = appendJSONLEnvelope(b, r)
	b = append(b, `,"stream":`...)
	b = strconv.AppendUint(b, uint64(r.Stream), 10)
	b = append(b, `,"method":`...)
	b = appendJSONString(b, r.Method)
	b = append(b, `,"path":`...)
	b = appendJSONString(b, r.Path)
	b = append(b, `,"authority":`...)
	b = appendJSONString(b, r.Authority)
	b = append(b, `,"headers":[`...)
	for i, h := range r.Headers {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '[')
		b = appendJSONString(b, h.Name)
		b = append(b, ',')
		b = appendJSONString(b, h.Value)
		b = append(b, ']')
	}
	b = append(b, `],"body":`...)
	if mode == jsonlBodyBase64 {
		b = append(b, '"')
		b = base64.StdEncoding.AppendEncode(b, r.Body)
		b = append(b, '"')
	} else {
		b = appendJSONString(b, r.Body)
	}
	b = append(b, `,"body_encoding":"`...)
	b = append(b, mode...)
	b = append(b, `","body_len":`...)
	b = strconv.AppendInt(b, int64(len(r.Body)), 10)
	b = append(b, `,"hdr_unknown":`...)
	b = strconv.AppendBool(b, r.HdrUnknown)
	if strings.HasPrefix(contentType, "application/grpc") {
		service, method, _ := strings.Cut(strings.TrimPrefix(r.Path, "/"), "/")
		b = append(b, `,"grpc":{"service":`...)
		b = appendJSONString(b, service)
		b = append(b, `,"method":`...)
		b = appendJSONString(b, method)
		if haveEnc {
			b = append(b, `,"encoding":`...)
			b = appendJSONString(b, grpcEncoding)
		}
		b = append(b, '}')
	}
	return append(b, "}\n"...), nil
}

// appendJSONLEnvelope appends the opening brace and the envelope fields, without a
// trailing comma.
func appendJSONLEnvelope(b []byte, rec record.Record) []byte {
	m := rec.Meta()
	b = append(b, `{"ts":"`...)
	b = m.Started.UTC().AppendFormat(b, time.RFC3339Nano)
	b = append(b, `","ts_ns":`...)
	b = strconv.AppendInt(b, m.Started.UnixNano(), 10)
	b = append(b, `,"id":"`...)
	b = hex.AppendEncode(b, m.ID[:])
	b = append(b, `","kind":`...)
	b = appendJSONString(b, rec.Kind())
	b = append(b, `,"source":`...)
	b = appendJSONString(b, m.Source)
	b = append(b, `,"proto":`...)
	b = appendJSONString(b, m.Proto)
	b = append(b, `,"conn":`...)
	return appendJSONString(b, m.Conn)
}

// isText reports whether body is valid UTF-8 with no C0 control byte other than
// \t, \n and \r: the auto body mode's test for rendering it as utf8.
func isText(body []byte) bool {
	for _, c := range body {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}
	return utf8.Valid(body)
}

// appendJSONString appends s as a quoted JSON string. Unlike encoding/json it does
// not escape <, > and &; like it, it escapes control characters, U+2028 and U+2029,
// and writes invalid UTF-8 as U+FFFD.
func appendJSONString[T string | []byte](dst []byte, s T) []byte {
	const hexDigits = "0123456789abcdef"
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch c {
			case '"', '\\':
				dst = append(dst, '\\', c)
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			}
			i++
			start = i
			continue
		}
		// at most utf8.UTFMax bytes: a small, non-escaping conversion for []byte
		r, size := utf8.DecodeRuneInString(string(s[i:min(i+utf8.UTFMax, len(s))]))
		switch {
		case r == utf8.RuneError && size == 1:
			dst = append(dst, s[start:i]...)
			dst = append(dst, `�`...)
		case r == ' ' || r == ' ':
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
		default:
			i += size
			continue
		}
		i += size
		start = i
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}
