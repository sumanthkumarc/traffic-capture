package main

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/grpcdecode"
)

// TestTcapBinaryHasNoDecodeDeps guards the dependency-isolation constraint (Interfaces:
// "grpcurl, protoreflect and snappy are imported only by cmd/tcap-decode /
// internal/grpcdecode"): the live-capture binary cmd/tcap must never pull them in.
func TestTcapBinaryHasNoDecodeDeps(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./cmd/tcap")
	cmd.Dir = moduleRoot(t)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("go list -deps ./cmd/tcap: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("go list -deps ./cmd/tcap: %v", err)
	}

	deps := string(out)
	for _, forbidden := range []string{
		"github.com/fullstorydev/grpcurl",
		"github.com/jhump/protoreflect",
		"github.com/golang/snappy",
	} {
		if strings.Contains(deps, forbidden) {
			t.Errorf("cmd/tcap must not depend on %s (dependency isolation broken)", forbidden)
		}
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == os.DevNull {
		t.Fatal("go env GOMOD returned no module (not inside a module?)")
	}
	return filepath.Dir(gomod)
}

// TestRunRecordsModeEndToEnd exercises the CLI's exit codes and summary line (a
// summary line on exit; exit 1 if decoded==0 and the input was non-empty),
// decoding a tiny records-mode fixture built against testdata/proto/test.proto.
func TestRunRecordsModeEndToEnd(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "records.txt")
	// One well-formed test.Echo/Say record: a single uncompressed gRPC envelope
	// wrapping an empty (all-default) SayRequest -- valid protobuf, decodes fine.
	record := "1 0123456789abcdef01234567 1700000000000000000 0\n" +
		"POST /test.Echo/Say HTTP/1.1\r\n" +
		"content-type: application/grpc\r\n" +
		"content-length: 5\r\n" +
		"\r\n" +
		"\x00\x00\x00\x00\x00" + // flag=0, len=0, empty message body
		"\n🐵🙈🙉\n"
	if err := os.WriteFile(in, []byte(record), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	out := filepath.Join(dir, "out.jsonl")
	var stderr bytes.Buffer
	code := run([]string{
		"--in", in,
		"--from", "records",
		"--proto-path", filepath.Join(moduleRoot(t), "testdata", "proto"),
		"--well-known-path", t.TempDir(), // unused by test.proto; present so nothing downloads
		"--out", out,
	}, &bytes.Buffer{}, &stderr)

	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr:\n%s", code, stderr.String())
	}
	summary := stderr.String()
	if !strings.Contains(summary, "decoded=1 skipped=0 badEnvelope=0 unknownMethod=0 decompressErr=0") {
		t.Errorf("summary line = %q, want decoded=1 and all other counters 0", summary)
	}

	gotOut, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read --out file: %v", err)
	}
	if n := strings.Count(strings.TrimRight(string(gotOut), "\n"), "\n") + 1; n != 1 {
		t.Errorf("output has %d lines, want 1:\n%s", n, gotOut)
	}
}

// TestRunUsageError exercises the --from-error path's usage exit code.
func TestRunUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--in", "x", "--proto-path", "y", "--from", "nonsense"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2; stderr:\n%s", code, stderr.String())
	}
}

// TestRunDecodedZeroNonEmptyInput exercises the "exit 1 if decoded==0 and the input
// was non-empty" rule: every record in a non-empty input resolves to an unknown
// method, so nothing is decoded.
func TestRunDecodedZeroNonEmptyInput(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "records.txt")
	record := "1 0123456789abcdef01234567 " + strconv.FormatInt(1700000000000000000, 10) + " 0\n" +
		"POST /test.Echo/NoSuchMethod HTTP/1.1\r\n" +
		"content-type: application/grpc\r\n" +
		"content-length: 5\r\n" +
		"\r\n" +
		"\x00\x00\x00\x00\x00" +
		"\n🐵🙈🙉\n"
	if err := os.WriteFile(in, []byte(record), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--in", in,
		"--from", "records",
		"--proto-path", filepath.Join(moduleRoot(t), "testdata", "proto"),
		"--well-known-path", t.TempDir(),
		"--out", "-",
	}, &stdout, &stderr)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "unknownMethod=1") {
		t.Errorf("summary line = %q, want unknownMethod=1", stderr.String())
	}
}

// failingWriter errors on every Write, simulating a broken stdout (e.g. a closed
// pipe downstream) to exercise the ErrOutputWrite -> exit 1 path end to end through
// run(), not just through internal/grpcdecode directly.
type failingWriter struct{}

func (failingWriter) Write(p []byte) (int, error) {
	return 0, errors.New("simulated broken stdout")
}

func TestRunOutputWriteErrorExitsOne(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "records.txt")
	record := "1 0123456789abcdef01234567 1700000000000000000 0\n" +
		"POST /test.Echo/Say HTTP/1.1\r\n" +
		"content-type: application/grpc\r\n" +
		"content-length: 5\r\n" +
		"\r\n" +
		"\x00\x00\x00\x00\x00" +
		"\n🐵🙈🙉\n"
	if err := os.WriteFile(in, []byte(record), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var stderr bytes.Buffer
	code := run([]string{
		"--in", in,
		"--from", "records",
		"--proto-path", filepath.Join(moduleRoot(t), "testdata", "proto"),
		"--well-known-path", t.TempDir(),
		"--out", "-",
	}, failingWriter{}, &stderr)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (broken --out is fatal); stderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "simulated broken stdout") {
		t.Errorf("stderr = %q, want it to mention the underlying write error", stderr.String())
	}
}

// TestRunMaxMessageBytesFlag checks --max-message-bytes is actually threaded through
// to the decoder: a compressed message that decompresses to more than the flag's
// (small, test-only) value is refused, counted as decompressErr, not decoded.
func TestRunMaxMessageBytesFlag(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "records.txt")

	// A gzip-compressed envelope whose decompressed size (a few KB of zeroes) is well
	// over the 16-byte --max-message-bytes this test passes.
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(bytes.Repeat([]byte{0}, 4096)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	hdr := make([]byte, 5)
	hdr[0] = 1 // compressed flag
	binary.BigEndian.PutUint32(hdr[1:], uint32(compressed.Len()))
	body := append(hdr, compressed.Bytes()...)

	record := "1 0123456789abcdef01234567 1700000000000000000 0\n" +
		"POST /test.Echo/Say HTTP/1.1\r\n" +
		"content-type: application/grpc\r\n" +
		"grpc-encoding: gzip\r\n" +
		"content-length: " + strconv.Itoa(len(body)) + "\r\n" +
		"\r\n" +
		string(body) +
		"\n🐵🙈🙉\n"
	if err := os.WriteFile(in, []byte(record), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--in", in,
		"--from", "records",
		"--proto-path", filepath.Join(moduleRoot(t), "testdata", "proto"),
		"--well-known-path", t.TempDir(),
		"--out", "-",
		"--max-message-bytes", "16",
	}, &stdout, &stderr)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (decoded==0, non-empty input); stderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "decompressErr=1") {
		t.Errorf("summary line = %q, want decompressErr=1 (the --max-message-bytes bound took effect)", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout should be empty, got:\n%s", stdout.Bytes())
	}
}

// TestRunNoMatchingInput: an --in that matches no file (e.g. a typo in a glob) is a
// usage error, exit 2 with a message on stderr, not a silent decoded=0 success.
func TestRunNoMatchingInput(t *testing.T) {
	dir := t.TempDir()
	for _, in := range []string{
		filepath.Join(dir, "no-such-capture*.gor"),
		filepath.Join(dir, "no-such-file.gor"),
	} {
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"--in", in,
			"--from", "records",
			"--proto-path", filepath.Join(moduleRoot(t), "testdata", "proto"),
			"--well-known-path", t.TempDir(),
			"--out", "-",
		}, &stdout, &stderr)
		if code != 2 {
			t.Errorf("--in %q: exit code = %d, want 2; stderr:\n%s", in, code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "matched no files") {
			t.Errorf("--in %q: stderr = %q, want a \"matched no files\" message", in, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("--in %q: stdout = %q, want empty", in, stdout.String())
		}
	}
}

// TestFetchWellKnownFlag: the hidden maintenance flag --fetch-well-known DIR downloads
// every well-known proto into DIR and exits 0 with no capture input; build.sh uses it
// to bundle the protos into the image. The download base is pointed at a local server.
func TestFetchWellKnownFlag(t *testing.T) {
	var mu sync.Mutex
	requested := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested[r.URL.Path] = true
		mu.Unlock()
		_, _ = io.WriteString(w, "syntax = \"proto3\";\n// "+r.URL.Path+"\n")
	}))
	defer srv.Close()
	old := wellKnownBaseURL
	wellKnownBaseURL = srv.URL
	defer func() { wellKnownBaseURL = old }()

	dir := filepath.Join(t.TempDir(), "well-known")
	var stdout, stderr bytes.Buffer
	code := run([]string{"--fetch-well-known", dir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr:\n%s", code, stderr.String())
	}
	files := grpcdecode.WellKnownFiles()
	if len(files) != 11 {
		t.Fatalf("WellKnownFiles() = %d entries, want 11", len(files))
	}
	for _, rel := range files {
		fi, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Errorf("%s not fetched: %v", rel, err)
			continue
		}
		if fi.Size() == 0 {
			t.Errorf("%s fetched empty", rel)
		}
	}
	mu.Lock()
	nRequested := len(requested)
	mu.Unlock()
	if nRequested != len(files) {
		t.Errorf("server saw %d distinct requests, want %d", nRequested, len(files))
	}

	// Hidden: --help does not advertise it.
	for _, h := range []string{"--help", "-h"} {
		var hout, herr bytes.Buffer
		run([]string{h}, &hout, &herr)
		if strings.Contains(hout.String(), "fetch-well-known") {
			t.Errorf("%s lists the hidden --fetch-well-known flag:\n%s", h, hout.String())
		}
	}
}

// TestRunHelp: --help and -h print the usage to stdout and exit 0 (same as tcap); a bad
// flag still prints the error and usage to stderr and exits 2.
func TestRunHelp(t *testing.T) {
	for _, h := range []string{"--help", "-h"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{h}, &stdout, &stderr)
		if code != 0 {
			t.Errorf("%s: exit code = %d, want 0; stderr:\n%s", h, code, stderr.String())
		}
		if !strings.HasPrefix(stdout.String(), "Usage of tcap-decode:") || !strings.Contains(stdout.String(), "-proto-path") {
			t.Errorf("%s: stdout = %q, want the usage", h, stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("%s: stderr = %q, want empty", h, stderr.String())
		}
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--no-such-flag"}, &stdout, &stderr)
	if code != 2 {
		t.Errorf("--no-such-flag: exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "flag provided but not defined") || !strings.Contains(stderr.String(), "-proto-path") {
		t.Errorf("--no-such-flag: stderr = %q, want the error and the usage", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("--no-such-flag: stdout = %q, want empty", stdout.String())
	}
}

// TestFetchWellKnownFlagFailsOnHTTPError: a failed download is a non-zero exit, so the
// image build stops instead of shipping an incomplete set.
func TestFetchWellKnownFlagFailsOnHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/validate.proto") {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "syntax = \"proto3\";\n")
	}))
	defer srv.Close()
	old := wellKnownBaseURL
	wellKnownBaseURL = srv.URL
	defer func() { wellKnownBaseURL = old }()

	var stdout, stderr bytes.Buffer
	code := run([]string{"--fetch-well-known", t.TempDir()}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("exit code = 0 with a 404 for validate.proto, want non-zero; stderr:\n%s", stderr.String())
	}
}
