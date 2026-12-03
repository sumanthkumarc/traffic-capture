// Package wire hand-encodes and decodes the EchoMsg wire format described by
// ../../echo.proto (string id = 1; bytes payload = 2) -- no protoc, no generated Go
// types, no protobuf library. The bench avoids protoc (to keep the module simple); of
// the two routes, committed generated code or a dynamic/codec approach, this is the
// codec approach, picked because the message is
// trivial (two length-delimited fields) and a hand-rolled encoder/decoder for exactly
// that shape is both less code and less risk than vendoring a pinned protoc-gen-go
// toolchain via Docker just to generate two structs.
//
// EchoMsg.Marshal/Unmarshal follow the real protobuf wire format (tag varint + length
// varint + raw bytes for each length-delimited field, proto3's "omit the zero value"
// rule), so tcap-decode's dynamicpb decoding -- driven by the real echo.proto -- reads
// these bytes exactly as if a generated client had produced them; the wire is
// indistinguishable from a protoc-generated client's.
//
// RegisterCodec overrides grpc-go's own default "proto" codec (which expects a
// google.golang.org/protobuf proto.Message, which EchoMsg deliberately is not) with
// echoCodec, so grpc.ClientConn.Invoke/grpc.Server's generated-free dispatch (see
// server/main.go's hand-written grpc.ServiceDesc) can marshal/unmarshal EchoMsg
// directly. This is safe confined to this throwaway bench module: nothing else in
// these binaries ever needs the real protobuf-backed "proto" codec that it replaces.
package wire

import (
	"encoding/binary"
	"fmt"

	"google.golang.org/grpc/encoding"
)

// EchoMsg mirrors echo.proto's EchoMsg message.
type EchoMsg struct {
	ID      string
	Payload []byte
}

// Marshal encodes m as protobuf wire bytes.
func (m *EchoMsg) Marshal() ([]byte, error) {
	var buf []byte
	if m.ID != "" {
		buf = appendTagLenBytes(buf, 1, []byte(m.ID))
	}
	if len(m.Payload) > 0 {
		buf = appendTagLenBytes(buf, 2, m.Payload)
	}
	return buf, nil
}

// Unmarshal decodes protobuf wire bytes (produced by Marshal, or by any real
// protobuf encoder for the same two-field message) back into m. Fields other than 1
// and 2 are skipped if length-delimited; this bench never sends varint/fixed fields,
// so anything else is an error.
func (m *EchoMsg) Unmarshal(data []byte) error {
	m.ID = ""
	m.Payload = nil
	for len(data) > 0 {
		field, wireType, n, err := readTag(data)
		if err != nil {
			return err
		}
		data = data[n:]
		if wireType != 2 {
			return fmt.Errorf("wire: field %d: unsupported wire type %d (only length-delimited is supported)", field, wireType)
		}
		length, n, err := readVarint(data)
		if err != nil {
			return err
		}
		data = data[n:]
		if uint64(len(data)) < length {
			return fmt.Errorf("wire: field %d: length %d exceeds remaining %d bytes", field, length, len(data))
		}
		value := data[:length]
		data = data[length:]
		switch field {
		case 1:
			m.ID = string(value)
		case 2:
			m.Payload = append([]byte(nil), value...)
		}
	}
	return nil
}

func appendTagLenBytes(buf []byte, field int, value []byte) []byte {
	buf = appendVarint(buf, uint64(field)<<3|2)
	buf = appendVarint(buf, uint64(len(value)))
	return append(buf, value...)
}

func appendVarint(buf []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(buf, tmp[:n]...)
}

func readVarint(data []byte) (value uint64, n int, err error) {
	value, n = binary.Uvarint(data)
	if n <= 0 {
		return 0, 0, fmt.Errorf("wire: malformed varint")
	}
	return value, n, nil
}

func readTag(data []byte) (field int, wireType int, n int, err error) {
	v, n, err := readVarint(data)
	if err != nil {
		return 0, 0, 0, err
	}
	return int(v >> 3), int(v & 0x7), n, nil
}

// echoCodec implements google.golang.org/grpc/encoding.Codec (the legacy, non-V2
// interface) for *EchoMsg only. grpc-go's own codec lookup (see
// google.golang.org/grpc's internal getCodec) checks the legacy registry
// (encoding.GetCodec) before the V2 one, so registering under the "proto" name here
// takes precedence over the real protobuf codec that google.golang.org/grpc/encoding/proto
// registers (as CodecV2) in its own init -- guaranteed to have already run by the time
// this package's RegisterCodec is called, since Go initializes every package an
// importer depends on before running the importer's own init/main.
type echoCodec struct{}

func (echoCodec) Marshal(v any) ([]byte, error) {
	m, ok := v.(*EchoMsg)
	if !ok {
		return nil, fmt.Errorf("wire: codec cannot marshal %T, want *EchoMsg", v)
	}
	return m.Marshal()
}

func (echoCodec) Unmarshal(data []byte, v any) error {
	m, ok := v.(*EchoMsg)
	if !ok {
		return fmt.Errorf("wire: codec cannot unmarshal into %T, want *EchoMsg", v)
	}
	return m.Unmarshal(data)
}

func (echoCodec) Name() string { return "proto" }

// RegisterCodec installs echoCodec as grpc-go's "proto" codec for this process.
// Call it once, before any Dial/NewClient or Serve (an init() in main is fine, and is
// how both server/main.go and client/main.go use it).
func RegisterCodec() {
	encoding.RegisterCodec(echoCodec{})
}
