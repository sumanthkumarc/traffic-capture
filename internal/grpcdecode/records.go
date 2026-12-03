package grpcdecode

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/fullstorydev/grpcurl"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

// Counters are the summary counts tcap-decode reports on exit, as
// "decoded=<n> skipped=<n> badEnvelope=<n> unknownMethod=<n> decompressErr=<n>".
type Counters struct {
	// Decoded counts gRPC messages successfully decoded and written as one JSONL
	// line each. A record/stream with N envelopes contributes up to N to Decoded.
	Decoded int
	// Skipped counts whole records that could not even be parsed as an HTTP/1.1
	// request+body (not a type-'1' record, or no end-of-headers), plus individual
	// envelopes whose protobuf failed to unmarshal/marshal once a method was found
	// (a malformed body, not an unknown method -- see UnknownMethod).
	Skipped int
	// BadEnvelope counts records whose body did not parse as consecutive
	// [flag(1) len(4BE) msg] gRPC envelopes consuming it exactly.
	BadEnvelope int
	// UnknownMethod counts envelopes whose :path did not resolve to a method in the
	// loaded proto descriptors.
	UnknownMethod int
	// DecompressErr counts envelopes whose compressed flag was set but no
	// registered codec could decompress them (wrong/missing magic, or corrupt data).
	DecompressErr int
}

// Add accumulates other into c.
func (c *Counters) Add(other Counters) {
	c.Decoded += other.Decoded
	c.Skipped += other.Skipped
	c.BadEnvelope += other.BadEnvelope
	c.UnknownMethod += other.UnknownMethod
	c.DecompressErr += other.DecompressErr
}

// ErrOutputWrite is wrapped into the error DecodeRecords/DecodeRaw return when
// writing a decoded message to --out fails: unlike a bad message (counted and
// skipped -- see Counters), a broken output destination can never produce correct
// output for anything after it, so it is fatal: DecodeRecords stops immediately
// rather than silently folding it into Skipped and continuing. cmd/tcap-decode's
// main.go checks errors.Is(err, ErrOutputWrite) to give this its own exit code.
var ErrOutputWrite = errors.New("writing decoded output failed")

// DecodeRecords reads tcap-rendered goreplay request records from r -- files written
// by gor --output-file, or by the internal dump script (dump-rg-topics.sh), both read
// via validate.ReadRecords -- and writes one JSONL OutputMessage line per gRPC
// message to out. A record's payload is "<method> <path> HTTP/1.1\r\n" + headers +
// "\r\n" + body, where body is one or more concatenated gRPC envelopes
// ([flag(1) len(4BE) msg]...); a stream with N envelopes yields N output lines.
// maxMessageBytes bounds how large a single envelope may decompress to (see
// DefaultMaxMessageBytes); exceeding it counts as DecompressErr for that message,
// never as an unbounded allocation. A write to out failing is fatal (ErrOutputWrite,
// above): DecodeRecords returns immediately, with the counters accumulated so far.
func DecodeRecords(r io.Reader, source grpcurl.DescriptorSource, registry *Registry, maxMessageBytes int64, out io.Writer) (Counters, error) {
	recs, err := validate.ReadRecords(r)
	if err != nil {
		return Counters{}, fmt.Errorf("read records: %w", err)
	}

	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	var c Counters
	for _, rec := range recs {
		if rec.Type != '1' {
			c.Skipped++
			continue
		}
		path, headers, body, ok := parseRenderedRequest(rec.Payload)
		if !ok {
			c.Skipped++
			continue
		}
		envelopes, ok := splitGRPCEnvelopes(body)
		if !ok {
			c.BadEnvelope++
			continue
		}
		for _, env := range envelopes {
			if err := decodeOneEnvelope(rec.TsNs, path, headers, env, source, registry, maxMessageBytes, enc, &c); err != nil {
				return c, err
			}
		}
	}
	return c, nil
}

// decodeOneEnvelope decompresses (if needed) and decodes a single gRPC envelope,
// writing it to enc and incrementing c.Decoded on success, or incrementing the
// matching failure counter otherwise. The only error it ever returns is a wrapped
// ErrOutputWrite: a bad message among many in a stream (an unresolvable method, a
// message over maxMessageBytes once decompressed, a corrupt envelope) is counted and
// skipped, never fatal to the rest of the input -- only the output destination
// itself failing stops DecodeRecords.
func decodeOneEnvelope(tsNs int64, path string, headers map[string]string, env envelope, source grpcurl.DescriptorSource, registry *Registry, maxMessageBytes int64, enc *json.Encoder, c *Counters) error {
	msg := env.payload
	if env.compressed {
		decompressed, err := registry.Decompress(msg, maxMessageBytes)
		if err != nil {
			c.DecompressErr++
			return nil
		}
		msg = decompressed
	}

	out, err := Decode(tsNs, path, headers, msg, source)
	if err != nil {
		if errors.Is(err, ErrUnknownMethod) {
			c.UnknownMethod++
		} else {
			c.Skipped++
		}
		return nil
	}
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("%w: %v", ErrOutputWrite, err)
	}
	c.Decoded++
	return nil
}

// DecodeRaw reads a legacy gor binary dump from r (meta "1 <24-hex id> <ts> <lat>" +
// raw TCP payload bytes of an HTTP/2 connection, possibly mid-connection, possibly
// starting with the h2 preface) and decodes it exactly like DecodeRecords: its records
// are parsed and sorted per connection by timestamp (legacyRawChunks), then driven
// through internal/adapter.HandleChunk, the same reassembly engine tcap's live capture
// uses, to render them into the goreplay-record shape DecodeRecords reads, captured in
// memory rather than written to a file.
func DecodeRaw(r io.Reader, source grpcurl.DescriptorSource, registry *Registry, maxMessageBytes int64, out io.Writer) (Counters, error) {
	chunks, err := legacyRawChunks(r)
	if err != nil {
		return Counters{}, fmt.Errorf("read legacy dump: %w", err)
	}
	var rendered bytes.Buffer
	a := adapter.New(adapter.Config{}, &rendered)
	for _, ch := range chunks {
		if err := a.HandleChunk(ch); err != nil {
			return Counters{}, fmt.Errorf("legacy dump adapter: %w", err)
		}
	}
	return DecodeRecords(&rendered, source, registry, maxMessageBytes, out)
}

// parseRenderedRequest splits a tcap-rendered HTTP/1.1 record payload into its gRPC
// :path (the request line's target), headers (pseudo-headers never appear here since
// tcap's own adapter.render already folds :method/:path/:authority into the request
// line and Host header; the record.CredentialHeaders headers are dropped defensively
// -- see Decode), and body. ok is false if payload is not a well-formed HTTP/1.1 request (no
// end-of-headers, or an empty/malformed request line).
func parseRenderedRequest(payload []byte) (path string, headers map[string]string, body []byte, ok bool) {
	headerEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	if headerEnd == -1 {
		return "", nil, nil, false
	}
	headerBytes := payload[:headerEnd]
	body = payload[headerEnd+4:]

	lines := bytes.Split(headerBytes, []byte("\r\n"))
	if len(lines) == 0 {
		return "", nil, nil, false
	}
	requestLine := strings.Fields(string(lines[0]))
	if len(requestLine) < 2 {
		return "", nil, nil, false
	}
	path = requestLine[1]

	headers = make(map[string]string, len(lines)-1)
	for _, line := range lines[1:] {
		if len(line) == 0 {
			continue
		}
		idx := bytes.IndexByte(line, ':')
		if idx == -1 {
			continue
		}
		name := strings.TrimSpace(string(line[:idx]))
		if record.IsCredentialHeader(name) {
			continue // defensive: must never reach output, even though tcap already strips them
		}
		value := strings.TrimSpace(string(line[idx+1:]))
		headers[name] = value
	}
	return path, headers, body, true
}

// envelope is one gRPC wire-format message: a 1-byte compressed flag and the message
// payload (still compressed, if compressed is set).
type envelope struct {
	compressed bool
	payload    []byte
}

// splitGRPCEnvelopes parses body as consecutive gRPC envelopes
// ([flag(1) len(4BE) msg]...). ok is false if body does not parse as a whole number
// of envelopes consuming it exactly -- a truncated header, or a declared length
// exceeding the remaining bytes. Envelopes successfully parsed before a malformed one
// is reached are still returned (so a partially-decodable stream is not silently
// turned into zero output), but ok is false, so the caller counts the whole record as
// BadEnvelope rather than trusting the rest of body was ever a valid boundary.
func splitGRPCEnvelopes(body []byte) ([]envelope, bool) {
	var envs []envelope
	for len(body) > 0 {
		if len(body) < 5 {
			return envs, false
		}
		flag := body[0]
		msgLen := binary.BigEndian.Uint32(body[1:5])
		if uint64(5)+uint64(msgLen) > uint64(len(body)) {
			return envs, false
		}
		envs = append(envs, envelope{compressed: flag&0x1 != 0, payload: body[5 : 5+msgLen]})
		body = body[5+msgLen:]
	}
	return envs, true
}
