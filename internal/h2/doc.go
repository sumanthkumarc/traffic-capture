// Package h2 holds the parts of HTTP/2 decoding that the capture path cannot take
// from golang.org/x/net/http2, and documents why.
//
// # Why not http2.Framer and hpack.Decoder
//
// The standard packages are a client and a server. They assume they own the
// connection and read a trusted, in-order, gap-free byte stream from a socket. The
// adapter's input is a passive copy of that stream (ecapture events or gor packet
// capture) which may:
//
//   - start in the middle of a connection, at an unknown frame boundary;
//   - have holes, from dropped packets or lost capture events;
//   - arrive out of order, or carry the same write twice.
//
// http2.Framer wraps an io.Reader and treats any malformed frame as fatal for the
// connection. It cannot try-parse a candidate write at offset 0 without consuming it,
// cannot check a 9-byte frame header for plausibility before trusting it, and has no
// notion of resyncing after a bad frame or of carrying a half-assembled frame across a
// reordered write. The frame header itself is four fields in nine bytes; the control
// around it is what the adapter's frame loop (internal/adapter, parseFrames and the
// alignment state machine) implements, and that control is the whole point.
//
// hpack.Decoder is strict by design: a reference to a dynamic-table entry it never saw
// is a compression error, and RFC 7541 makes that fatal for the connection. When the
// capture attaches mid-connection the blocks that filled the table are gone, so every
// later header block on that connection would fail forever. Decoder in this package
// keeps going: an unknown reference becomes a placeholder field (callers count it as
// hdrUnknown and emit the request with that field missing, or drop it as Partial when
// the method or path is affected), while the dynamic table is still maintained from the
// blocks that are seen, so decoding recovers once the peer re-sends its common headers.
// Callers can also reset the table deliberately after a detected gap, which the standard
// decoder does not expose.
//
// # What is reused
//
// The field type (hpack.HeaderField), the static table semantics and Huffman decoding
// come from golang.org/x/net/http2/hpack. Tests encode with golang.org/x/net/http2 so
// every fixture is produced by the real encoder. Nothing from the transport layer
// (stream state machine, flow control, settings negotiation) is needed to decode
// captured bytes.
package h2
