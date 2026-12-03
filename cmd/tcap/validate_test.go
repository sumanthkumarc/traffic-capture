package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// TestValidateChunkFilesReadsRotatedSet: `tcap validate cap.gor` loads every chunk
// the file sink rotated into (cap_0.gor, cap_1.gor, ...), and `tcap validate
// cap.gor.gz` the gzip-compressed ones, named as gor names them (cap.gor_0.gz, ...).
func TestValidateChunkFilesReadsRotatedSet(t *testing.T) {
	const n = 5
	for _, tc := range []struct{ name, chunk, notChunk string }{
		{"cap.gor", "cap_%d.gor", ""},
		{"cap.gor.gz", "cap.gor_%d.gz", "cap_%d.gor.gz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			named := filepath.Join(dir, tc.name)
			u, err := sink.ParseOutput("file://"+named+"?queue-limit=2", sink.Options{})
			if err != nil {
				t.Fatal(err)
			}
			s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < n; i++ {
				r := &record.Request{
					Common: record.Common{ID: [12]byte{byte(i)}, Started: time.Unix(1764547200, int64(i))},
					Method: "POST", Path: fmt.Sprintf("/i/%d", i), Authority: "h",
					Body: []byte(fmt.Sprintf(`{"i":%d}`, i)),
				}
				if err := s.Write(context.Background(), r); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf(tc.chunk, i))); err != nil {
					t.Fatalf("chunk %d: %v", i, err)
				}
				if tc.notChunk != "" {
					if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf(tc.notChunk, i))); !os.IsNotExist(err) {
						t.Fatalf("non-gor chunk name %s present (or stat failed: %v)", fmt.Sprintf(tc.notChunk, i), err)
					}
				}
			}

			var stdout, stderr bytes.Buffer
			code := run([]string{"validate", named}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("validate exit %d, stderr %q\n%s", code, stderr.String(), stdout.String())
			}
			if !strings.Contains(stdout.String(), fmt.Sprintf("Records: %d\n", n)) {
				t.Fatalf("validate did not load all %d records:\n%s", n, stdout.String())
			}
			// HasAuthorization is HasCredentialHeader's deprecated alias, printed after it.
			if !strings.Contains(stdout.String(), "HasCredentialHeader: 0\nHasAuthorization: 0\n") {
				t.Errorf("validate output lacks HasCredentialHeader and its HasAuthorization alias:\n%s", stdout.String())
			}
		})
	}
}
