package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

// validateUsage is `tcap validate --help`'s output.
const validateUsage = `Usage:
  tcap validate [--bodies json|none] <file>...

Checks goreplay record files from a capture run: every record is a request,
Content-Length matches the body, no credential header (Authorization,
Proxy-Authorization, X-Amz-Security-Token) got through, and (with --bodies json) every
body is JSON or NDJSON. gor's <stem>_<N><ext> chunk files are
picked up alongside each named file (cap.gor: cap_0.gor, cap_1.gor, ...); files whose
name ends in .gz are gunzipped (cap.gor.gz: cap.gor_0.gz, ...). Exit 0 if everything
checked out, 1 otherwise, 2 on a usage error or an unreadable file.

Flags:
  --bodies json|none
    	body check: json (JSON or NDJSON bodies) or none (any body, e.g. gRPC) (default json)
`

// runValidate implements `tcap validate [--bodies json|none] <file>...`. Each
// file argument is read; if gor wrote it without --output-file-append, its numbered
// sibling chunks (<stem>_<N><ext>) are included too, in numeric order. Records from
// every file are concatenated before checking.
func runValidate(args []string, stdout, stderr io.Writer) int {
	bodies := "json"
	var files []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--help", "-h":
			fmt.Fprint(stdout, validateUsage)
			return 0
		case "--bodies":
			i++
			if i >= len(args) {
				fmt.Fprintln(stderr, "tcap: --bodies requires a value (json or none)")
				return 2
			}
			bodies = args[i]
		default:
			files = append(files, args[i])
		}
	}
	if bodies != "json" && bodies != "none" {
		fmt.Fprintf(stderr, "tcap: --bodies must be json or none, got %q\n", bodies)
		return 2
	}
	if len(files) == 0 {
		fmt.Fprintln(stderr, "tcap: validate requires at least one file")
		return 2
	}

	var all []validate.Record
	for _, f := range files {
		for _, path := range chunkFiles(f) {
			recs, err := readRecordsFile(path)
			if err != nil {
				fmt.Fprintf(stderr, "tcap: %s: %v\n", path, err)
				return 2
			}
			all = append(all, recs...)
		}
	}

	report := validate.Check(all, validate.Options{BodyCheck: bodies})
	fmt.Fprintf(stdout, "Records: %d\n", report.Records)
	fmt.Fprintf(stdout, "NotRequest: %d\n", report.NotRequest)
	fmt.Fprintf(stdout, "CLMismatch: %d\n", report.CLMismatch)
	fmt.Fprintf(stdout, "BadBody: %d\n", report.BadBody)
	fmt.Fprintf(stdout, "HasCredentialHeader: %d\n", report.HasCredentialHeader)
	// Deprecated alias of HasCredentialHeader (same value), kept for one release.
	fmt.Fprintf(stdout, "HasAuthorization: %d\n", report.HasAuthorization)
	fmt.Fprintf(stdout, "Errors: %d\n", len(report.Errors))
	for _, e := range report.Errors {
		fmt.Fprintf(stdout, "  %s\n", e)
	}

	if report.OK() {
		return 0
	}
	return 1
}

// readRecordsFile reads one record file, gunzipping it when its name ends in .gz.
func readRecordsFile(path string) ([]validate.Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	}
	return validate.ReadRecords(r)
}

// chunkFiles returns f itself (if it exists) followed by any <stem>_<N><ext> sibling
// chunk files, in numeric order -- gor's naming when run without
// --output-file-append, and the file sink's. <ext> is filepath.Ext, so cap.gor.gz's
// chunks are cap.gor_<N>.gz.
func chunkFiles(f string) []string {
	dir := filepath.Dir(f)
	base := filepath.Base(f)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	prefix := stem + "_"

	var result []string
	if _, err := os.Stat(f); err == nil {
		result = append(result, f)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return result
	}

	type chunk struct {
		n    int
		path string
	}
	var chunks []chunk
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ext) {
			continue
		}
		numStr := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ext)
		n, err := strconv.Atoi(numStr)
		if err != nil {
			continue
		}
		chunks = append(chunks, chunk{n, filepath.Join(dir, name)})
	}
	sort.Slice(chunks, func(i, j int) bool { return chunks[i].n < chunks[j].n })
	for _, c := range chunks {
		result = append(result, c.path)
	}
	return result
}
