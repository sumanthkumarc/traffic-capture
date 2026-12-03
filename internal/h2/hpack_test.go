package h2

import (
	"encoding/hex"
	"testing"
)

func TestStaticTableSize(t *testing.T) {
	// RFC 7541: static table has exactly 61 entries
	if len(StaticTable) != 61 {
		t.Errorf("expected StaticTable to have 61 entries, got %d", len(StaticTable))
	}

	// Verify entry 1 is :authority
	if StaticTable[0].Name != ":authority" {
		t.Errorf("StaticTable[0] should be :authority, got %s", StaticTable[0].Name)
	}

	// Verify entry 61 (:www-authenticate) is the last entry
	if StaticTable[60].Name != "www-authenticate" {
		t.Errorf("StaticTable[60] should be www-authenticate, got %s", StaticTable[60].Name)
	}
}

func TestDecodeRFC7541C4(t *testing.T) {
	// RFC 7541 C.4.1: Decoding a header block with Huffman encoding
	// Hex: 828684418cf1e3c2e5f23a6ba0ab90f4ff
	// Expected: [:method GET, :scheme http, :path /, :authority www.example.com]
	block := hexDecode(t, "828684418cf1e3c2e5f23a6ba0ab90f4ff")

	d := NewDecoder()
	fields, err := d.Decode(block)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(fields) != 4 {
		t.Fatalf("expected 4 fields, got %d", len(fields))
	}

	tests := []struct {
		name  string
		value string
	}{
		{":method", "GET"},
		{":scheme", "http"},
		{":path", "/"},
		{":authority", "www.example.com"},
	}

	for i, test := range tests {
		if fields[i].Name != test.name || fields[i].Value != test.value {
			t.Errorf("field %d: expected %s=%s, got %s=%s",
				i, test.name, test.value, fields[i].Name, fields[i].Value)
		}
	}

	if d.Len() != 1 {
		t.Errorf("expected d.Len()==1, got %d", d.Len())
	}
}

func TestUnknownDynamicIndexContinues(t *testing.T) {
	// Block: 0xbe followed by 0x82
	// 0xbe: indexed field with index 62 (on empty table, unknown)
	// 0x82: indexed field with index 2 (static, :method GET)
	block := []byte{0xbe, 0x82}

	d := NewDecoder()
	fields, err := d.Decode(block)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(fields) != 2 {
		t.Fatalf("expected 2 fields, got %d", len(fields))
	}

	if !IsUnknown(fields[0]) {
		t.Errorf("first field should be unknown")
	}

	if fields[1].Name != ":method" || fields[1].Value != "GET" {
		t.Errorf("second field should be :method GET, got %s=%s",
			fields[1].Name, fields[1].Value)
	}
}

func TestLiteralWithUnknownNameStillIndexed(t *testing.T) {
	// Literal with incremental indexing: 0x7f 0x00 0x01 'x'
	// 0x7f: prefix 6 bits all 1 (63 in 6-bit encoding, needs continuation)
	// 0x00: continuation byte (0)
	// 0x01: string length 1
	// 'x': value "x"
	block := []byte{0x7f, 0x00, 0x01, 'x'}

	d := NewDecoder()
	fields, err := d.Decode(block)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(fields) != 1 {
		t.Fatalf("expected 1 field, got %d", len(fields))
	}

	// Even though the name is unknown, the entry was still indexed
	if d.Len() != 1 {
		t.Errorf("expected d.Len()==1, got %d", d.Len())
	}
}

func TestNoSizeEviction(t *testing.T) {
	// Insert 200 literal-with-indexing entries of 100-byte values
	// Eviction should be by entry count only (cap 4096), not by size
	d := NewDecoder()

	// Build a literal-with-indexing block for a 100-byte value
	// Format: 01xxxxxx (literal with incremental indexing, name index 0)
	// Then: string length (100-byte value needs 2 bytes for length encoding)
	// Then: 100 'a' bytes
	for i := 0; i < 200; i++ {
		// 0x40: literal with incremental indexing, name index 0
		// 0x64: 100 in decimal (fits in one byte since < 127)
		value := make([]byte, 100)
		for j := range value {
			value[j] = 'a'
		}

		// Build block: 0x40 (literal with index 0) + "name" string + "value" string
		// String format: length byte + string
		name := []byte("x")
		block := []byte{0x40, byte(len(name))}
		block = append(block, name...)
		block = append(block, byte(len(value)))
		block = append(block, value...)

		_, err := d.Decode(block)
		if err != nil {
			t.Fatalf("iteration %d: unexpected error: %v", i, err)
		}
	}

	if d.Len() != 200 {
		t.Errorf("expected d.Len()==200, got %d", d.Len())
	}
}

// Helper function to decode hex strings
func hexDecode(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode error: %v", err)
	}
	return b
}
