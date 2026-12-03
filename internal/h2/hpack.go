package h2

import (
	"errors"
	"fmt"

	"golang.org/x/net/http2/hpack"
)

// Decoder is an HPACK decoder that keeps going when a header block
// references dynamic-table entries it never saw (capture attached mid-connection).
// Unknown references decode to placeholder fields instead of failing the block.
type Decoder struct {
	dyn     []hpack.HeaderField // newest first
	size    uint32
	maxSize uint32
}

const (
	unknownPrefix = "<unknown-idx-"
	maxDynEntries = 4096
)

func NewDecoder() *Decoder { return &Decoder{maxSize: 4096} }

func IsUnknown(f hpack.HeaderField) bool {
	return len(f.Name) > len(unknownPrefix) && f.Name[:len(unknownPrefix)] == unknownPrefix
}

func (d *Decoder) at(idx uint64) hpack.HeaderField {
	if idx >= 1 && idx <= uint64(len(StaticTable)) {
		return StaticTable[idx-1]
	}
	di := idx - uint64(len(StaticTable)) - 1
	if di < uint64(len(d.dyn)) {
		return d.dyn[di]
	}
	return hpack.HeaderField{Name: fmt.Sprintf("%s%d>", unknownPrefix, idx)}
}

func (d *Decoder) add(f hpack.HeaderField) {
	d.dyn = append([]hpack.HeaderField{f}, d.dyn...)
	d.size += f.Size()
	d.evict()
}

// evict caps the table by entry count only. Size-based eviction can't be trusted when
// entries have placeholder names, and keeping extra old entries is harmless: the
// encoder never references an index beyond its own (smaller) table.
func (d *Decoder) evict() {
	for len(d.dyn) > maxDynEntries {
		last := d.dyn[len(d.dyn)-1]
		d.dyn = d.dyn[:len(d.dyn)-1]
		d.size -= last.Size()
	}
}

// Len returns the number of entries in the dynamic table.
func (d *Decoder) Len() int {
	return len(d.dyn)
}

var errShort = errors.New("hpack: truncated block")

func readInt(b []byte, n uint) (uint64, []byte, error) {
	if len(b) == 0 {
		return 0, nil, errShort
	}
	mask := byte(1<<n - 1)
	v := uint64(b[0] & mask)
	b = b[1:]
	if v < uint64(mask) {
		return v, b, nil
	}
	var m uint
	for {
		if len(b) == 0 {
			return 0, nil, errShort
		}
		c := b[0]
		b = b[1:]
		v += uint64(c&0x7f) << m
		if c&0x80 == 0 {
			return v, b, nil
		}
		m += 7
		if m > 63 {
			return 0, nil, errors.New("hpack: integer overflow")
		}
	}
}

func readString(b []byte) (string, []byte, error) {
	if len(b) == 0 {
		return "", nil, errShort
	}
	huff := b[0]&0x80 != 0
	l, b, err := readInt(b, 7)
	if err != nil {
		return "", nil, err
	}
	if uint64(len(b)) < l {
		return "", nil, errShort
	}
	raw := b[:l]
	b = b[l:]
	if !huff {
		return string(raw), b, nil
	}
	s, err := hpack.HuffmanDecodeToString(raw)
	return s, b, err
}

// Decode parses one complete header block.
func (d *Decoder) Decode(b []byte) ([]hpack.HeaderField, error) {
	var out []hpack.HeaderField
	for len(b) > 0 {
		c := b[0]
		switch {
		case c&0x80 != 0: // indexed field
			idx, rest, err := readInt(b, 7)
			if err != nil {
				return out, err
			}
			b = rest
			out = append(out, d.at(idx))
		case c&0xc0 == 0x40, c&0xf0 == 0x00, c&0xf0 == 0x10: // literal (incremental / without / never indexed)
			prefix := uint(4)
			indexing := c&0xc0 == 0x40
			if indexing {
				prefix = 6
			}
			idx, rest, err := readInt(b, prefix)
			if err != nil {
				return out, err
			}
			b = rest
			var f hpack.HeaderField
			if idx == 0 {
				if f.Name, b, err = readString(b); err != nil {
					return out, err
				}
			} else {
				f.Name = d.at(idx).Name
			}
			if f.Value, b, err = readString(b); err != nil {
				return out, err
			}
			f.Sensitive = c&0xf0 == 0x10
			if indexing {
				d.add(f)
			}
			out = append(out, f)
		case c&0xe0 == 0x20: // dynamic table size update
			sz, rest, err := readInt(b, 5)
			if err != nil {
				return out, err
			}
			b = rest
			d.maxSize = uint32(sz)
			d.evict()
		default:
			return out, fmt.Errorf("hpack: bad prefix byte 0x%x", c)
		}
	}
	return out, nil
}

// RFC 7541 Appendix A.
// StaticTable is the HPACK static table (61 entries per RFC 7541).
var StaticTable = []hpack.HeaderField{
	{Name: ":authority"}, {Name: ":method", Value: "GET"}, {Name: ":method", Value: "POST"},
	{Name: ":path", Value: "/"}, {Name: ":path", Value: "/index.html"}, {Name: ":scheme", Value: "http"},
	{Name: ":scheme", Value: "https"}, {Name: ":status", Value: "200"}, {Name: ":status", Value: "204"},
	{Name: ":status", Value: "206"}, {Name: ":status", Value: "304"}, {Name: ":status", Value: "400"},
	{Name: ":status", Value: "404"}, {Name: ":status", Value: "500"}, {Name: "accept-charset"},
	{Name: "accept-encoding", Value: "gzip, deflate"}, {Name: "accept-language"}, {Name: "accept-ranges"},
	{Name: "accept"}, {Name: "access-control-allow-origin"}, {Name: "age"}, {Name: "allow"},
	{Name: "authorization"}, {Name: "cache-control"}, {Name: "content-disposition"},
	{Name: "content-encoding"}, {Name: "content-language"}, {Name: "content-length"},
	{Name: "content-location"}, {Name: "content-range"}, {Name: "content-type"}, {Name: "cookie"},
	{Name: "date"}, {Name: "etag"}, {Name: "expect"}, {Name: "expires"}, {Name: "from"}, {Name: "host"},
	{Name: "if-match"}, {Name: "if-modified-since"}, {Name: "if-none-match"}, {Name: "if-range"},
	{Name: "if-unmodified-since"}, {Name: "last-modified"}, {Name: "link"}, {Name: "location"},
	{Name: "max-forwards"}, {Name: "proxy-authenticate"}, {Name: "proxy-authorization"}, {Name: "range"},
	{Name: "referer"}, {Name: "refresh"}, {Name: "retry-after"}, {Name: "server"}, {Name: "set-cookie"},
	{Name: "strict-transport-security"}, {Name: "transfer-encoding"}, {Name: "user-agent"}, {Name: "vary"},
	{Name: "via"}, {Name: "www-authenticate"},
}
