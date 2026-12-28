package adapter

// HTTP/1.1 connection parsing. Unlike the HTTP/2 path (h2conn.go), parsing here needs
// no persistent per-connection object beyond conn.buf itself: every call re-derives
// "what's the next complete request, if any" from whatever bytes are currently
// buffered, so there is nothing else to keep in sync across events.

import (
	"bytes"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2/hpack"
)

// maxH1Body bounds HTTP/1.1 memory in two places (see parseH1 and parseOneH1Request): a
// declared Content-Length above this is rejected, and a connection's buffered-but-not-
// yet-a-complete-request bytes above this are dropped. ecapture events carry no close
// signal and a stalled or hostile peer could otherwise grow conn.buf forever.
const maxH1Body = 16 << 20 // 16 MiB

// h1Methods are the request methods recognized for protocol detection (adapter.go's
// detectProto) and for resyncing onto the next request boundary (couldBeMethodStart).
// Each includes its trailing space, matching how it appears at the front of a buffer.
var h1Methods = []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ", "OPTIONS "}

// looksLikeH1Request reports whether data begins with one of the recognized HTTP/1.1
// request methods.
func looksLikeH1Request(data []byte) bool {
	for _, m := range h1Methods {
		if bytes.HasPrefix(data, []byte(m)) {
			return true
		}
	}
	return false
}

// couldBeMethodStart reports whether buf, as it stands, either already starts with a
// recognized method or is short enough that it might still become one once more bytes
// arrive. False means buf has drifted off a request boundary (garbage left over after a
// malformed chunk, or a stream that was already mid-body when ecapture attached) and
// parseH1 should resync instead of buffering forever.
func couldBeMethodStart(buf []byte) bool {
	for _, m := range h1Methods {
		mb := []byte(m)
		if len(buf) >= len(mb) {
			if bytes.HasPrefix(buf, mb) {
				return true
			}
		} else if bytes.HasPrefix(mb, buf) {
			return true
		}
	}
	return false
}

// h1Status is the outcome of trying to parse one HTTP/1.1 request (or one chunked
// body) from the front of a buffer.
type h1Status int

const (
	h1Incomplete h1Status = iota // not enough bytes yet; wait for more and retry unchanged
	h1Malformed                  // bytes present but not valid HTTP/1.1; drop and resync
	h1OK                         // a complete request (or chunked body) was parsed
)

// parseH1 consumes as many complete HTTP/1.1 requests as are available at the front of
// c.buf, rendering each one via (*Adapter).render (shared with the HTTP/2 path). Per
// the package's truncation rule, a truncated event means the request its data belongs
// to can never be completed correctly, so the whole buffer is dropped without any
// parsing attempt and reassembly resumes fresh on the next event.
func (a *Adapter) parseH1(c *conn, truncated bool) error {
	if truncated {
		c.buf = nil
		return nil
	}

	now := a.now()
	for len(c.buf) > 0 {
		if !couldBeMethodStart(c.buf) {
			a.addStat(func(s *Stats) { s.ResyncDrops++ })
			c.buf = nil
			return nil
		}

		consumed, req, status := parseOneH1Request(c.buf, now)
		switch status {
		case h1Incomplete:
			// Bound memory: a stalled/never-completing request must not grow c.buf
			// forever (e.g. a declared chunked body that never sends its terminating
			// 0-size chunk).
			if len(c.buf) > maxH1Body {
				a.addStat(func(s *Stats) { s.ResyncDrops++ })
				c.buf = nil
			}
			return nil
		case h1Malformed:
			a.addStat(func(s *Stats) { s.ResyncDrops++ })
			c.buf = nil
			return nil
		default: // h1OK
			c.buf = c.buf[consumed:]
			req.proto, req.conn = "h1", c.id
			if err := a.render(req); err != nil {
				return err
			}
		}
	}
	return nil
}

// parseOneH1Request attempts to parse one complete HTTP/1.1 request from the front of
// buf: a request line and headers up to "\r\n\r\n", then a body sized by Content-Length
// or de-chunked from a "Transfer-Encoding: chunked" body. started stamps the returned
// request (the same value is used for every request parsed out of one event, matching
// the granularity ecapture actually gives us: one timestamp per write).
func parseOneH1Request(buf []byte, started time.Time) (consumed int, req requestParts, status h1Status) {
	hdrEnd := bytes.Index(buf, []byte("\r\n\r\n"))
	if hdrEnd < 0 {
		return 0, requestParts{}, h1Incomplete
	}

	reqLine, headerLines := splitHeaderLines(buf[:hdrEnd])
	method, path, ok := parseRequestLine(reqLine)
	if !ok {
		return 0, requestParts{}, h1Malformed
	}

	var authority string
	contentLength := -1
	chunked := false
	var hdrs []hpack.HeaderField
	for _, line := range headerLines {
		name, value, ok := splitHeaderLine(line)
		if !ok {
			continue // blank or malformed header line: skip rather than fail the request
		}
		switch strings.ToLower(name) {
		case "host":
			authority = value
		case "content-length":
			n, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || n < 0 {
				return 0, requestParts{}, h1Malformed
			}
			contentLength = n
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(value), "chunked") {
				chunked = true
			}
		default:
			hdrs = append(hdrs, hpack.HeaderField{Name: name, Value: value})
		}
	}

	bodyStart := hdrEnd + 4
	rest := buf[bodyStart:]

	var body []byte
	var bodyConsumed int
	switch {
	case chunked:
		b, n, dstatus := dechunk(rest)
		if dstatus != h1OK {
			return 0, requestParts{}, dstatus
		}
		body, bodyConsumed = b, n
	case contentLength >= 0:
		if contentLength > maxH1Body {
			return 0, requestParts{}, h1Malformed
		}
		if len(rest) < contentLength {
			return 0, requestParts{}, h1Incomplete
		}
		body, bodyConsumed = rest[:contentLength], contentLength
	default:
		body, bodyConsumed = nil, 0
	}

	return bodyStart + bodyConsumed, requestParts{
		started:   started,
		method:    method,
		path:      path,
		authority: authority,
		headers:   hdrs,
		body:      body,
	}, h1OK
}

// dechunk decodes a "Transfer-Encoding: chunked" body from the front of buf: a sequence
// of "<hex-size>[;ext]\r\n<data>\r\n" chunks terminated by a zero-size chunk, an optional
// trailer section, and a final "\r\n". Chunk extensions and trailers are both ignored
// (a replayed request needs only the body), not forwarded. Returns the decoded body,
// how many bytes of buf the whole chunked body (including its terminator) consumed,
// and h1OK/h1Incomplete/h1Malformed with the same meaning as parseOneH1Request.
func dechunk(buf []byte) (body []byte, consumed int, status h1Status) {
	pos := 0
	for {
		i := bytes.Index(buf[pos:], []byte("\r\n"))
		if i < 0 {
			return nil, 0, h1Incomplete
		}
		sizeLine := buf[pos : pos+i]
		if j := bytes.IndexByte(sizeLine, ';'); j >= 0 {
			sizeLine = sizeLine[:j] // ignore chunk extensions
		}
		size, err := strconv.ParseUint(strings.TrimSpace(string(sizeLine)), 16, 64)
		if err != nil {
			return nil, 0, h1Malformed
		}
		pos += i + 2

		if size == 0 {
			// Trailer section (ignored): consume one line at a time, each ending in
			// "\r\n", until an empty line ends the chunked body (with no trailers at
			// all, that empty line is immediately here). Never search ahead for
			// "\r\n\r\n" as the end marker — if a pipelined request follows in the same
			// buffer, that would match *its* header terminator instead and swallow its
			// request line/headers as if they were this message's trailers.
			for {
				j := bytes.Index(buf[pos:], []byte("\r\n"))
				if j < 0 {
					return nil, 0, h1Incomplete
				}
				if j == 0 {
					return body, pos + 2, h1OK
				}
				pos += j + 2 // consume this trailer line; keep looking for the blank line
			}
		}

		if size > maxH1Body || uint64(len(body))+size > maxH1Body {
			return nil, 0, h1Malformed
		}
		if len(buf) < pos+int(size)+2 {
			return nil, 0, h1Incomplete
		}
		body = append(body, buf[pos:pos+int(size)]...)
		pos += int(size)
		if !bytes.HasPrefix(buf[pos:], []byte("\r\n")) {
			return nil, 0, h1Malformed
		}
		pos += 2
	}
}

// splitHeaderLines splits a "\r\n"-joined header block (the request line plus header
// lines, not including the trailing blank line) into the request line and the
// remaining header lines.
func splitHeaderLines(block []byte) (reqLine []byte, headers [][]byte) {
	lines := bytes.Split(block, []byte("\r\n"))
	if len(lines) == 0 {
		return nil, nil
	}
	return lines[0], lines[1:]
}

// parseRequestLine parses "METHOD PATH HTTP/x.y" into method and path. ok is false if
// the line doesn't have exactly 3 space-separated fields or the method isn't one of the
// recognized ones in h1Methods.
func parseRequestLine(line []byte) (method, path string, ok bool) {
	fields := bytes.Fields(line)
	if len(fields) != 3 {
		return "", "", false
	}
	m := string(fields[0])
	for _, known := range h1Methods {
		if m+" " == known {
			return m, string(fields[1]), true
		}
	}
	return "", "", false
}

// splitHeaderLine splits one "Name: Value" header line. ok is false for a blank or
// malformed (no ':') line, which the caller simply skips rather than failing the whole
// request over. Whitespace around the name is trimmed too, so "Authorization : x" is
// still recognized (and stripped by render) as a strip-list header.
func splitHeaderLine(line []byte) (name, value string, ok bool) {
	i := bytes.IndexByte(line, ':')
	if i < 0 {
		return "", "", false
	}
	return strings.TrimSpace(string(line[:i])), strings.TrimSpace(string(line[i+1:])), true
}
