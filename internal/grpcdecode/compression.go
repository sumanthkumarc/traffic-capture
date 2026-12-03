// Package grpcdecode decodes offline-captured gRPC traffic (tcap-rendered goreplay
// records, or legacy gor binary-mode dumps routed through the adapter's plain path)
// into JSON, using runtime-loaded proto descriptors (grpcurl/protoreflect) -- no code
// generation required.
//
// Dependency isolation: grpcurl, protoreflect and golang/snappy are imported only by
// this package and cmd/tcap-decode (see TestTcapBinaryHasNoDecodeDeps in
// cmd/tcap-decode), never by the live-capture binary (cmd/tcap) or anything it
// imports.
//
// Ported from the goreplay-grpc-parser project's internal/compression,
// internal/decoder and internal/wellknown packages (which have no tests of their
// own): compression.go/snappy.go/gzip.go/decoder.go/wellknown.go keep that logic;
// records.go is new orchestration -- reading tcap's own record formats and splitting
// a gRPC message stream's envelopes, which the parser (Kafka-driven, one message
// assumed per stream) never needed to do.
package grpcdecode

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// DefaultMaxMessageBytes bounds how large a single decompressed gRPC message may be
// (tcap-decode's --max-message-bytes flag default): captured traffic is untrusted
// input, and a compressed envelope claiming a small on-wire size can still expand to
// an enormous decompressed one (a decompression bomb). 64 MiB comfortably covers any
// legitimate gRPC message (gRPC's own default max is 4 MiB; this leaves generous
// headroom for services that raise it) while still bounding worst-case memory use per
// message.
const DefaultMaxMessageBytes = 64 << 20 // 64 MiB

// ErrMessageTooLarge is wrapped into the error a Decompressor returns when the
// decompressed output would exceed the caller's maxBytes limit.
var ErrMessageTooLarge = errors.New("decompressed message exceeds limit")

// Decompressor is the interface implemented by each compression codec.
type Decompressor interface {
	// Magic returns the byte prefix that identifies this codec's stream format.
	// The registry uses this to auto-detect the correct decompressor.
	// Return nil to disable magic-based auto-detection.
	Magic() []byte

	// Decompress decompresses src and returns the original bytes, refusing (wrapping
	// ErrMessageTooLarge) to materialize more than maxBytes bytes -- captured traffic
	// is untrusted, so a compressed envelope must never be allowed to decompress
	// without bound.
	Decompress(src []byte, maxBytes int64) ([]byte, error)
}

// Registry holds a set of Decompressor implementations and selects the right one
// automatically based on magic-byte matching.
type Registry struct {
	codecs []Decompressor
}

// NewRegistry returns a Registry pre-populated with the provided codecs.
func NewRegistry(codecs ...Decompressor) *Registry {
	return &Registry{codecs: codecs}
}

// Default returns a Registry with the Snappy and Gzip codecs registered -- the two
// compressions tcap-decode auto-detects by magic bytes (snappy's framing magic, and
// gzip's 1f 8b).
func Default() *Registry {
	return NewRegistry(SnappyDecompressor{}, GzipDecompressor{})
}

// Decompress auto-detects the codec from src's magic bytes and decompresses, refusing
// to produce more than maxBytes bytes (see ErrMessageTooLarge). Returns an error if
// no registered codec matches.
func (r *Registry) Decompress(src []byte, maxBytes int64) ([]byte, error) {
	for _, c := range r.codecs {
		if m := c.Magic(); len(m) > 0 && bytes.HasPrefix(src, m) {
			return c.Decompress(src, maxBytes)
		}
	}
	return nil, fmt.Errorf("no registered codec matched payload (len=%d, prefix=%x)", len(src), preview(src))
}

func preview(b []byte) []byte {
	if len(b) > 8 {
		return b[:8]
	}
	return b
}

// readLimited reads all of r into memory, refusing (ErrMessageTooLarge) to buffer
// more than maxBytes: it reads at most maxBytes+1 bytes via io.LimitReader, so
// detecting the overflow never itself requires materializing the oversized output --
// the one extra byte is enough to tell "exactly maxBytes" and "more than maxBytes"
// apart. Shared by every Decompressor implementation.
func readLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(r, maxBytes+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > maxBytes {
		return nil, fmt.Errorf("%w (limit %d bytes)", ErrMessageTooLarge, maxBytes)
	}
	return buf.Bytes(), nil
}
