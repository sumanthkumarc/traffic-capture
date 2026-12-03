package adapter

import (
	"encoding/binary"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// grpcContentTypePrefix identifies a gRPC request body by its content-type header.
// gRPC never sends Content-Length -- its own length framing lives in the envelope
// instead -- so render's declared-content-length drop rule can't apply to it; a gRPC
// body with no declared content-length is instead accepted only if validGRPCEnvelopes
// confirms the body parses exactly as one or more gRPC message envelopes. Matched as a
// prefix so it also covers "application/grpc+proto", "application/grpc-web", etc.
const grpcContentTypePrefix = "application/grpc"

// isGRPCContentType reports whether headers (render's already pseudo-header-stripped
// requestParts.headers) carry a "content-type" starting with grpcContentTypePrefix.
func isGRPCContentType(headers []hpack.HeaderField) bool {
	for _, f := range headers {
		if strings.EqualFold(f.Name, "content-type") {
			return strings.HasPrefix(f.Value, grpcContentTypePrefix)
		}
	}
	return false
}

// grpcEnvelopeHeaderLen is the size of one gRPC message envelope's fixed header: a
// 1-byte compressed-message flag followed by a 4-byte big-endian message length
// (https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md#length-prefixed-message-framing).
const grpcEnvelopeHeaderLen = 5

// validGRPCEnvelopes reports whether body parses as zero or more consecutive gRPC
// length-prefixed message envelopes -- [compressed-flag(1) message-length(4,
// big-endian) message(message-length)], repeated -- that consume body exactly, with no
// trailing or missing bytes. It only checks the framing: the compressed flag and
// message bytes are never interpreted, matching render's "no decompression" rule --
// the body it emits is the same raw bytes, flag included.
func validGRPCEnvelopes(body []byte) bool {
	for len(body) > 0 {
		if len(body) < grpcEnvelopeHeaderLen {
			return false
		}
		msgLen := binary.BigEndian.Uint32(body[1:grpcEnvelopeHeaderLen])
		if uint64(grpcEnvelopeHeaderLen)+uint64(msgLen) > uint64(len(body)) {
			return false
		}
		body = body[uint64(grpcEnvelopeHeaderLen)+uint64(msgLen):]
	}
	return true
}
