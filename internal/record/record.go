// Package record defines the captured records every output encoder consumes.
package record

import (
	"strings"
	"time"
)

// Common is what every record kind carries; encoders and drivers read it through
// Record.Meta().
type Common struct {
	ID      [12]byte  // hex-encoded, the 24-character gor record id
	Started time.Time // when the record's first bytes were seen
	Source  string    // capture source: "tls" or "plain"
	Proto   string    // wire protocol it was reassembled from: "h2", "h1"; later "resp", "pgwire", ...
	Conn    string    // the capture's connection key (adapter Chunk.Conn)
}

// Meta returns c itself, so a record embedding Common satisfies Record.Meta.
func (c *Common) Meta() *Common { return c }

// Record is any captured record. Kind names the record type: "http" for Request.
type Record interface {
	Meta() *Common
	Kind() string
}

// Header is one HTTP header field.
type Header struct{ Name, Value string }

// CredentialHeaders are the credential header names (lowercase) that must never leave
// tcap: the adapter strips them from every request (adapter.DefaultStripHeaders refers
// to this list), and the encoders and decoders that see headers refuse or drop them
// again, defensively. It lives here, in the leaf package they all import, so there is
// one list and no import cycle. A replayer must inject its own credentials (and re-sign
// SigV4 requests: a copied signature would be stale or invalid anyway).
var CredentialHeaders = []string{
	// The request's own credential: a Bearer/Basic token, or an AWS SigV4 signature.
	"authorization",
	// A credential for an HTTP proxy on the path, as sensitive as authorization.
	"proxy-authorization",
	// The STS session token sent on every SigV4 request signed with temporary
	// credentials (DynamoDB, S3, SQS, STS, ...): with the access key id it is a usable
	// credential on its own, until it expires.
	"x-amz-security-token",
}

// IsCredentialHeader reports whether name (any case) is one of CredentialHeaders.
func IsCredentialHeader(name string) bool {
	for _, c := range CredentialHeaders {
		if strings.EqualFold(name, c) {
			return true
		}
	}
	return false
}

// Request is one reassembled, finished HTTP request, ready to encode. The adapter
// builds it after its header strip: Headers never carries a CredentialHeaders header,
// content-length or transfer-encoding, so no encoder can forward a credential.
type Request struct {
	Common
	Stream uint32 // HTTP/2 stream id; 0 for HTTP/1.1

	Method, Path, Authority string

	Headers []Header // wire order; pseudo-headers and Host are not included
	Body    []byte

	// HdrUnknown reports that at least one header field could not be decoded (an
	// HPACK reference from before a mid-connection attach) and was left out.
	HdrUnknown bool
}

var _ Record = (*Request)(nil)

// Kind implements Record.
func (*Request) Kind() string { return "http" }
