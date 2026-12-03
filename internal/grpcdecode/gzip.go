package grpcdecode

import (
	"bytes"
	"compress/gzip"
	"fmt"
)

// gzipMagic is gzip's own two-byte magic number (RFC 1952).
var gzipMagic = []byte{0x1f, 0x8b}

// GzipDecompressor decodes gzip streams (grpc-encoding: gzip). Not part of the
// goreplay-grpc-parser (which only ever registered Snappy); tcap-decode adds
// it as a second auto-detected codec, using the standard library -- no new
// dependency.
type GzipDecompressor struct{}

func (GzipDecompressor) Magic() []byte { return gzipMagic }

func (GzipDecompressor) Decompress(src []byte, maxBytes int64) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(src))
	if err != nil {
		return nil, fmt.Errorf("gzip decompress: %w", err)
	}
	defer r.Close()
	b, err := readLimited(r, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("gzip decompress: %w", err)
	}
	return b, nil
}
