package grpcdecode

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"testing"

	"github.com/golang/snappy"
)

// errWriter is an io.Writer whose every Write fails, simulating a broken --out
// destination (a full disk, a closed pipe, ...).
type errWriter struct {
	err error
}

func (w errWriter) Write(p []byte) (int, error) { return 0, w.err }

// TestDecodeGzipBombBounded feeds a gzip payload whose decompressed size exceeds a
// small test limit: decoding it must be counted as DecompressErr (not Decoded), and
// -- because readLimited bounds the copy to maxBytes+1 -- must never materialize the
// true (much larger) decompressed size.
func TestDecodeGzipBombBounded(t *testing.T) {
	source := loadTestDescriptor(t)

	// A highly compressible payload: gzip turns ~5MiB of zero bytes into a few KB,
	// but decompressing it fully would allocate ~5MiB. The limit below (256 bytes)
	// is far smaller, so readLimited must stop at maxBytes+1 bytes copied, not at
	// the full 5MiB.
	const trueSize = 5 << 20
	const testLimit = 256

	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := io.Copy(w, io.LimitReader(zeroReader{}, trueSize)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	rec := buildRecord(testConnID, 1700000000000000006, "POST", "/test.Echo/Say",
		map[string]string{"content-type": "application/grpc", "grpc-encoding": "gzip"},
		grpcEnvelope(true, compressed.Bytes()))

	var out bytes.Buffer
	counters, err := DecodeRecords(bytes.NewReader(rec), source, Default(), testLimit, &out)
	if err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	if want := (Counters{DecompressErr: 1}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}
	if out.Len() != 0 {
		t.Errorf("a decompression-bomb message must never be emitted, got:\n%s", out.Bytes())
	}
}

// TestDecodeSnappyBombBounded is TestDecodeGzipBombBounded's Snappy counterpart.
func TestDecodeSnappyBombBounded(t *testing.T) {
	source := loadTestDescriptor(t)

	const trueSize = 5 << 20
	const testLimit = 256

	var compressed bytes.Buffer
	w := snappy.NewBufferedWriter(&compressed)
	if _, err := io.Copy(w, io.LimitReader(zeroReader{}, trueSize)); err != nil {
		t.Fatalf("snappy write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("snappy close: %v", err)
	}

	rec := buildRecord(testConnID, 1700000000000000007, "POST", "/test.Echo/Say",
		map[string]string{"content-type": "application/grpc", "grpc-encoding": "snappy"},
		grpcEnvelope(true, compressed.Bytes()))

	var out bytes.Buffer
	counters, err := DecodeRecords(bytes.NewReader(rec), source, Default(), testLimit, &out)
	if err != nil {
		t.Fatalf("DecodeRecords: %v", err)
	}
	if want := (Counters{DecompressErr: 1}); counters != want {
		t.Fatalf("counters = %+v, want %+v", counters, want)
	}
	if out.Len() != 0 {
		t.Errorf("a decompression-bomb message must never be emitted, got:\n%s", out.Bytes())
	}
}

// TestRegistryDecompressReturnsErrMessageTooLarge checks the sentinel directly (not
// just the counter it drives in records.go), and that readLimited's bound is exact:
// a decompressed size of exactly maxBytes succeeds, one byte more fails.
func TestRegistryDecompressReturnsErrMessageTooLarge(t *testing.T) {
	const limit = 100

	mk := func(n int) []byte {
		var compressed bytes.Buffer
		w := gzip.NewWriter(&compressed)
		if _, err := io.Copy(w, io.LimitReader(zeroReader{}, int64(n))); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
		return compressed.Bytes()
	}

	if _, err := Default().Decompress(mk(limit), limit); err != nil {
		t.Errorf("decompressing exactly limit bytes should succeed, got %v", err)
	}
	_, err := Default().Decompress(mk(limit+1), limit)
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Errorf("decompressing limit+1 bytes: err = %v, want wrapping ErrMessageTooLarge", err)
	}
}

// zeroReader is an io.Reader of infinite zero bytes, paired with io.LimitReader to
// build an arbitrarily large, highly-compressible payload without holding it all in
// memory at once.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// TestDecodeRecordsOutputWriteErrorIsFatal checks that a failing --out write stops
// DecodeRecords immediately with a wrapped ErrOutputWrite, rather than folding the
// failure into Skipped and continuing as if nothing happened.
func TestDecodeRecordsOutputWriteErrorIsFatal(t *testing.T) {
	source := loadTestDescriptor(t)
	body, _ := mustMarshalSayRequest(t, source, "will not be written", 1, "n", nil)
	rec := buildRecord(testConnID, 1700000000000000008, "POST", "/test.Echo/Say",
		map[string]string{"content-type": "application/grpc"}, grpcEnvelope(false, body))

	wantErr := errors.New("disk full")
	_, err := DecodeRecords(bytes.NewReader(rec), source, Default(), DefaultMaxMessageBytes, errWriter{err: wantErr})
	if err == nil {
		t.Fatal("DecodeRecords: want an error when --out fails to write, got nil")
	}
	if !errors.Is(err, ErrOutputWrite) {
		t.Errorf("err = %v, want it to wrap ErrOutputWrite", err)
	}
	if !bytes.Contains([]byte(err.Error()), []byte(wantErr.Error())) {
		t.Errorf("err = %v, want it to mention the underlying write error %q", err, wantErr)
	}
}
