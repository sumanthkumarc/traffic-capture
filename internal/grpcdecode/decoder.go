package grpcdecode

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fullstorydev/grpcurl"
	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/dynamic"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// OutputMessage is one decoded gRPC message, JSONL-encoded (one line per message) to
// tcap-decode's --out. Same shape as the goreplay-grpc-parser's own
// internal/decoder.OutputMessage.
type OutputMessage struct {
	Timestamp int64             `json:"timestamp"`
	Method    string            `json:"method"`
	Headers   map[string]string `json:"headers"`
	Request   json.RawMessage   `json:"request"`
}

// ErrUnknownMethod is wrapped into the error Decode returns when path does not
// resolve to a method in the loaded descriptor source, so callers (records.go) can
// tell an unknown-method miss apart from a malformed-protobuf failure and count it
// separately (the unknownMethod counter).
var ErrUnknownMethod = errors.New("unknown method")

// Decode converts one gRPC request (an HTTP/2 :path, its non-pseudo headers, and one
// already-decompressed message body) into an OutputMessage, using source for dynamic
// (no code generation) protobuf decoding: path "/pkg.Svc/M" resolves to descriptor
// symbol "pkg.Svc.M" via source.FindSymbol, whose input type is used to unmarshal
// body and then marshal it back out as JSON.
//
// headers is copied into the output with pseudo-headers (any key starting with ":")
// and the credential headers (record.CredentialHeaders: authorization,
// proxy-authorization, x-amz-security-token; any case) stripped -- the latter
// defensively: tcap's own capture path already strips them before this ever runs, but
// they must never reach this output either way.
func Decode(timestamp int64, path string, headers map[string]string, body []byte, source grpcurl.DescriptorSource) (*OutputMessage, error) {
	symbolName := grpcPathToMethod(path)
	md, err := source.FindSymbol(symbolName)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUnknownMethod, symbolName, err)
	}
	methodDesc, ok := md.(*desc.MethodDescriptor)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not a method descriptor", ErrUnknownMethod, symbolName)
	}

	dynMsg := dynamic.NewMessage(methodDesc.GetInputType())
	if err := dynMsg.Unmarshal(body); err != nil {
		return nil, fmt.Errorf("protobuf unmarshal failed: %w", err)
	}
	jsonBytes, err := dynMsg.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("JSON marshal failed: %w", err)
	}

	outputHeaders := make(map[string]string, len(headers))
	for k, v := range headers {
		if strings.HasPrefix(k, ":") || record.IsCredentialHeader(k) {
			continue
		}
		outputHeaders[k] = v
	}

	return &OutputMessage{
		Timestamp: timestamp,
		Method:    strings.TrimPrefix(path, "/"),
		Headers:   outputHeaders,
		Request:   json.RawMessage(jsonBytes),
	}, nil
}

// LoadDescriptorSource parses all .proto files under protoPath and returns a
// DescriptorSource for runtime symbol lookup. wellKnownPath is added as a second
// import root (for protos that import google/api, google/protobuf or validate -- see
// wellknown.go); it need not exist if protoPath's protos import nothing from it.
func LoadDescriptorSource(protoPath, wellKnownPath string) (grpcurl.DescriptorSource, error) {
	// Proto imports use paths like "proto/myservice/service.proto", so the import
	// root must be the parent of the proto/ directory.
	protoRoot := filepath.Dir(filepath.Clean(protoPath))
	importPaths := []string{protoRoot, wellKnownPath}

	var protoFiles []string
	for _, absPath := range findProtos(protoPath) {
		rel, err := filepath.Rel(protoRoot, absPath)
		if err != nil {
			return nil, fmt.Errorf("rel path error for %s: %w", absPath, err)
		}
		protoFiles = append(protoFiles, rel)
	}
	return grpcurl.DescriptorSourceFromProtoFiles(importPaths, protoFiles...)
}

// grpcPathToMethod converts /package.Service/Method -> package.Service.Method for use
// as a proto descriptor symbol lookup key.
func grpcPathToMethod(path string) string {
	path = strings.TrimPrefix(path, "/")
	idx := strings.LastIndex(path, "/")
	if idx < 0 {
		return path
	}
	return path[:idx] + "." + path[idx+1:]
}

// findProtos recursively returns absolute paths of all .proto files under dir.
func findProtos(dir string) []string {
	var result []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return result
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if e.IsDir() {
			result = append(result, findProtos(path)...)
		} else if strings.HasSuffix(e.Name(), ".proto") {
			result = append(result, path)
		}
	}
	return result
}
