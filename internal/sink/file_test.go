package sink_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

// openFileSink parses raw and opens it, failing the test on any error.
func openFileSink(t *testing.T, raw string) sink.Sink {
	t.Helper()
	u, err := sink.ParseOutput(raw, sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	if err != nil {
		t.Fatalf("OpenAll: %v", err)
	}
	return s
}

func writeAll(t *testing.T, s sink.Sink, reqs []*record.Request) {
	t.Helper()
	for i, r := range reqs {
		if err := s.Write(context.Background(), r); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
}

func closeSink(t *testing.T, s sink.Sink) {
	t.Helper()
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// readFileRecords reads a gor file, gunzipping it when its name ends in .gz.
func readFileRecords(t *testing.T, path string) []validate.Record {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r io.Reader = bytes.NewReader(b)
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(r)
		if err != nil {
			t.Fatalf("%s: gzip: %v", filepath.Base(path), err)
		}
		r = zr
	}
	recs, err := validate.ReadRecords(r)
	if err != nil {
		t.Fatalf("%s: ReadRecords: %v", filepath.Base(path), err)
	}
	return recs
}

// dirNames lists the file names in dir, sorted.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

func TestFileFirstChunkIsStemUnderscoreZero(t *testing.T) {
	dir := t.TempDir()
	s := openFileSink(t, "file://"+dir+"/cap.gor")
	reqs, _ := encodedRequests(3)
	writeAll(t, s, reqs)
	closeSink(t, s)

	if _, err := os.Stat(filepath.Join(dir, "cap.gor")); !os.IsNotExist(err) {
		t.Fatalf("cap.gor exists (or stat failed: %v); the first chunk must be cap_0.gor", err)
	}
	if got := dirNames(t, dir); !slices.Equal(got, []string{"cap_0.gor"}) {
		t.Fatalf("files = %v, want [cap_0.gor]", got)
	}
	if n := len(readFileRecords(t, filepath.Join(dir, "cap_0.gor"))); n != 3 {
		t.Fatalf("cap_0.gor has %d records, want 3", n)
	}
	fi, err := os.Stat(filepath.Join(dir, "cap_0.gor"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm&^0o660 != 0 {
		t.Fatalf("cap_0.gor mode %v, want at most 0660", perm)
	}
}

func TestFileRotatesOnQueueLimit(t *testing.T) {
	dir := t.TempDir()
	s := openFileSink(t, "file://"+dir+"/cap.gor?queue-limit=2")
	reqs, _ := encodedRequests(5)
	writeAll(t, s, reqs)
	closeSink(t, s)

	want := []string{"cap_0.gor", "cap_1.gor", "cap_2.gor"}
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	for i, n := range []int{2, 2, 1} {
		if got := len(readFileRecords(t, filepath.Join(dir, want[i]))); got != n {
			t.Errorf("%s has %d records, want %d", want[i], got, n)
		}
	}
}

func TestFileRotatesOnSizeLimit(t *testing.T) {
	const n = 4
	reqs, _ := encodedRequests(n)
	longest := 0
	for _, r := range reqs {
		b, err := sink.Gor{}.Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		longest = max(longest, len(b))
	}

	dir := t.TempDir()
	s := openFileSink(t, "file://"+dir+"/cap.gor?size-limit="+strconv.Itoa(longest+1))
	writeAll(t, s, reqs)
	closeSink(t, s)

	names := dirNames(t, dir)
	if len(names) != n {
		t.Fatalf("files = %v, want %d chunks", names, n)
	}
	for i := range n {
		name := "cap_" + strconv.Itoa(i) + ".gor"
		if got := len(readFileRecords(t, filepath.Join(dir, name))); got != 1 {
			t.Errorf("%s has %d records, want 1", name, got)
		}
	}
}

func TestFileAppendTruncatesSinglePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cap.gor")
	if err := os.WriteFile(path, []byte("stale bytes from an earlier run\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openFileSink(t, "file://"+path+"?append=1&queue-limit=1")
	reqs, _ := encodedRequests(3)
	writeAll(t, s, reqs)
	closeSink(t, s)

	if got := dirNames(t, dir); !slices.Equal(got, []string{"cap.gor"}) {
		t.Fatalf("files = %v, want exactly [cap.gor]", got)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("stale")) {
		t.Fatal("cap.gor still holds the earlier run's bytes; append mode must truncate")
	}
	if n := len(readFileRecords(t, path)); n != 3 {
		t.Fatalf("cap.gor has %d records, want 3", n)
	}
}

// TestFileGzipSuffix: a name ending in .gz is gzip-compressed chunk by chunk, and
// chunks are named as goreplay's FileOutput.filename() names them: the index goes
// before filepath.Ext, which is ".gz" (cap.gor.gz → cap.gor_0.gz, cap.gor_1.gz).
func TestFileGzipSuffix(t *testing.T) {
	const n = 7
	dir := t.TempDir()
	s := openFileSink(t, "file://"+dir+"/cap.gor.gz?queue-limit=4")
	reqs, _ := encodedRequests(n)
	writeAll(t, s, reqs)
	closeSink(t, s)

	want := []string{"cap.gor_0.gz", "cap.gor_1.gz"}
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "cap_0.gor.gz")); !os.IsNotExist(err) {
		t.Fatalf("cap_0.gor.gz exists (or stat failed: %v); gor names gz chunks cap.gor_N.gz", err)
	}
	var recs []validate.Record
	for i, wantN := range []int{4, 3} {
		got := readFileRecords(t, filepath.Join(dir, want[i])) // gunzips
		if len(got) != wantN {
			t.Fatalf("%s has %d records, want %d", want[i], len(got), wantN)
		}
		recs = append(recs, got...)
	}
	if rep := validate.Check(recs, validate.Options{BodyCheck: "json"}); !rep.OK() {
		t.Fatalf("validate.Check: %d errors", len(rep.Errors))
	}
}

func TestFileRejectsRelativePathAndMissingDir(t *testing.T) {
	for _, raw := range []string{"file:relative.gor", "file:./x/cap.gor", "FILE:cap.gor"} {
		wantErr(t, raw, "sink file: path must be absolute")
	}
	// The scheme is mandatory: a bare path cannot silently become a file output.
	for _, raw := range []string{"/abs/cap.gor", "cap.gor"} {
		if _, err := sink.ParseOutput(raw, sink.Options{}); err == nil {
			t.Errorf("ParseOutput(%q) = nil error, want a missing-scheme error", raw)
		}
	}

	// A directory that does not exist is not created: Open fails.
	dir := t.TempDir()
	u, err := sink.ParseOutput("file://"+dir+"/missing/cap.gor", sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if u.Path != dir+"/missing/cap.gor" || len(u.Hosts) != 0 {
		t.Fatalf("Path %q Hosts %v, want the absolute path and no hosts", u.Path, u.Hosts)
	}
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	if err == nil {
		_ = s.Close(context.Background())
		t.Fatal("OpenAll into a missing directory = nil error")
	}
	if !strings.HasPrefix(err.Error(), "sink file: ") {
		t.Errorf("error %q does not name the sink", err)
	}
	if got := dirNames(t, dir); len(got) != 0 {
		t.Fatalf("Open created %v", got)
	}
}

func TestFileRejectsHostForm(t *testing.T) {
	for _, raw := range []string{"file://relative.gor", "file://host/abs.gor", "file://", "file:"} {
		wantErr(t, raw, "sink file: path must be file:///abs/path")
	}
	// An OutputURL built without ParseOutput is checked again at Open.
	u := sink.OutputURL{Scheme: "file", Hosts: []string{"relative.gor"}, Format: "gor"}
	if _, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{}); err == nil ||
		err.Error() != "sink file: path must be file:///abs/path" {
		t.Fatalf("OpenAll(host form) error = %v", err)
	}
}

func TestFileCloseFlushesAndSyncs(t *testing.T) {
	dir := t.TempDir()
	// An interval far longer than the test: only Close can put the records on disk.
	s := openFileSink(t, "file://"+dir+"/cap.gor?flush-interval=1h")
	reqs, _ := encodedRequests(5)
	writeAll(t, s, reqs)
	path := filepath.Join(dir, "cap_0.gor")
	if fi, err := os.Stat(path); err != nil {
		t.Fatalf("before Close: %v", err)
	} else if fi.Size() != 0 {
		t.Fatalf("before Close: chunk has %d bytes; want it empty (records still buffered)", fi.Size())
	}
	closeSink(t, s)
	if n := len(readFileRecords(t, path)); n != 5 {
		t.Fatalf("after Close cap_0.gor has %d records, want 5", n)
	}
	if err := s.Write(context.Background(), reqs[0]); err == nil {
		t.Fatal("Write after Close = nil error")
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestFileFlushesOnInterval(t *testing.T) {
	dir := t.TempDir()
	s := openFileSink(t, "file://"+dir+"/cap.gor?flush-interval=10ms")
	defer closeSink(t, s)
	reqs, _ := encodedRequests(2)
	writeAll(t, s, reqs)
	path := filepath.Join(dir, "cap_0.gor")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, _ := os.ReadFile(path); bytes.Count(b, []byte(sink.GorPayloadSeparator)) == 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("records not flushed to disk within 5s at flush-interval=10ms")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestFileContinuesAfterExistingChunks: like gor, a new run never truncates an
// earlier run's chunks; numbering continues after the highest one present.
func TestFileContinuesAfterExistingChunks(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"cap_0.gor", "cap_3.gor", "cap.gor", "capture_9.gor", "cap_x.gor"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := openFileSink(t, "file://"+dir+"/cap.gor?queue-limit=1")
	reqs, _ := encodedRequests(2)
	writeAll(t, s, reqs)
	closeSink(t, s)

	for _, name := range []string{"cap_4.gor", "cap_5.gor"} {
		if n := len(readFileRecords(t, filepath.Join(dir, name))); n != 1 {
			t.Errorf("%s has %d records, want 1", name, n)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "cap_3.gor")); string(b) != "old" {
		t.Error("cap_3.gor was overwritten")
	}
}

// TestFileRefusesDeviceAndProcPaths: the file sink cannot be pointed at the process's
// stdout (or any device) to bypass the stdout sink's --allow-stdout-output guard.
func TestFileRefusesDeviceAndProcPaths(t *testing.T) {
	const want = "sink file: path under /dev, /proc or /sys is not allowed; use the stdout sink with --allow-stdout-output"
	for _, p := range []string{"/dev/stdout", "/dev/fd/1", "/proc/self/fd/1", "/sys/kernel/x.gor",
		"/dev", "/tmp/../dev/stdout", "//dev/stderr", "/dev/./null"} {
		for _, q := range []string{"", "?append=1"} {
			for _, opts := range []sink.Options{{}, {AllowStdout: true}} {
				raw := "file://" + p + q // "//dev/stderr" gives file:////dev/stderr, path //dev/stderr
				_, err := sink.ParseOutput(raw, opts)
				if err == nil || err.Error() != want {
					t.Errorf("ParseOutput(%q, AllowStdout=%v): error %v, want the /dev,/proc,/sys refusal", raw, opts.AllowStdout, err)
				}
			}
		}
	}
	// Names that merely start with the same letters are ordinary paths.
	for _, p := range []string{"/devices/cap.gor", "/process/cap.gor", "/system/cap.gor"} {
		if _, err := sink.ParseOutput("file://"+p, sink.Options{}); err != nil {
			t.Errorf("ParseOutput(file://%s): %v", p, err)
		}
	}
}

func TestFileParamsValidated(t *testing.T) {
	dir := t.TempDir()
	for _, q := range []string{"append=true", "append=0", "size-limit=1KB", "size-limit=32mb", "size-limit=2GB",
		"size-limit=4096", "size-limit=0", "queue-limit=256", "flush-interval=250ms", "format=gor"} {
		if _, err := sink.ParseOutput("file://"+dir+"/cap.gor?"+q, sink.Options{}); err != nil {
			t.Errorf("?%s: %v", q, err)
		}
	}
	for q, want := range map[string]string{
		"append=maybe":       "sink file: append: must be a boolean (1, 0, true, false)",
		"size-limit=32XB":    "sink file: size-limit: must be a byte count with an optional KB, MB or GB suffix",
		"size-limit=-1MB":    "sink file: size-limit: must be a byte count with an optional KB, MB or GB suffix",
		"queue-limit=-1":     "sink file: queue-limit: must be a non-negative integer",
		"flush-interval=0s":  "sink file: flush-interval: must be a positive duration such as 1s",
		"flush-interval=abc": "sink file: flush-interval: must be a positive duration such as 1s",
		"bogus=1":            "sink file: unknown parameter bogus",
	} {
		wantErr(t, "file://"+dir+"/cap.gor?"+q, want)
	}
}
