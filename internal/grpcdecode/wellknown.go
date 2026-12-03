package grpcdecode

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// DefaultWellKnownDir is where well-known protos are downloaded to when
// --well-known-path is unset (and no bundled copy sits next to the executable) or
// does not already exist.
const DefaultWellKnownDir = "/tmp/well-known-protos"

// BundledWellKnownDirName is the directory, next to the running executable, that holds
// a bundled copy of the well-known protos (in the image: /opt/tcap/well-known).
const BundledWellKnownDirName = "well-known"

// DefaultWellKnownBaseURL is the host every well-known proto is downloaded from.
const DefaultWellKnownBaseURL = "https://raw.githubusercontent.com"

// wellKnownProtos maps each relative proto path to its download path under the base
// URL (DefaultWellKnownBaseURL unless a test overrides it).
var wellKnownProtos = map[string]string{
	"google/api/annotations.proto":     "/googleapis/googleapis/master/google/api/annotations.proto",
	"google/api/http.proto":            "/googleapis/googleapis/master/google/api/http.proto",
	"google/protobuf/any.proto":        "/protocolbuffers/protobuf/main/src/google/protobuf/any.proto",
	"google/protobuf/descriptor.proto": "/protocolbuffers/protobuf/main/src/google/protobuf/descriptor.proto",
	"google/protobuf/duration.proto":   "/protocolbuffers/protobuf/main/src/google/protobuf/duration.proto",
	"google/protobuf/struct.proto":     "/protocolbuffers/protobuf/main/src/google/protobuf/struct.proto",
	"google/protobuf/timestamp.proto":  "/protocolbuffers/protobuf/main/src/google/protobuf/timestamp.proto",
	"google/protobuf/wrappers.proto":   "/protocolbuffers/protobuf/main/src/google/protobuf/wrappers.proto",
	"google/protobuf/empty.proto":      "/protocolbuffers/protobuf/main/src/google/protobuf/empty.proto",
	"google/protobuf/field_mask.proto": "/protocolbuffers/protobuf/main/src/google/protobuf/field_mask.proto",
	"validate/validate.proto":          "/bufbuild/protoc-gen-validate/main/validate/validate.proto",
}

// Test seams: the download base used by ResolveWellKnown, and how the running
// executable's path is found.
var (
	wellKnownBaseURL = DefaultWellKnownBaseURL
	executable       = os.Executable
)

var httpClient = &http.Client{Timeout: 60 * time.Second}

// WellKnownFiles returns the relative paths of the well-known protos, sorted.
func WellKnownFiles() []string {
	out := make([]string, 0, len(wellKnownProtos))
	for rel := range wellKnownProtos {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// ResolveWellKnown returns a local directory containing the well-known proto files
// (google/api, google/protobuf, validate) commonly imported by gRPC services:
//
//   - flagVal set and an existing directory: used directly, nothing is downloaded;
//   - flagVal set but missing: the files are downloaded to DefaultWellKnownDir;
//   - flagVal unset: a "well-known" directory next to the running executable is used if
//     it exists (the image ships one), otherwise the files are downloaded to
//     DefaultWellKnownDir.
//
// Downloads skip files already present; the chosen directory and every download URL
// are logged.
func ResolveWellKnown(flagVal string) (string, error) {
	if flagVal != "" {
		if _, err := os.Stat(flagVal); err == nil {
			log.Printf("tcap-decode: using well-known protos from %s", flagVal)
			return flagVal, nil
		}
		log.Printf("tcap-decode: well-known path %q not found, downloading to %s", flagVal, DefaultWellKnownDir)
		return downloadWellKnown(DefaultWellKnownDir, wellKnownBaseURL)
	}
	if dir, ok := bundledWellKnownDir(); ok {
		log.Printf("tcap-decode: using well-known protos from %s (bundled next to the executable)", dir)
		return dir, nil
	}
	return downloadWellKnown(DefaultWellKnownDir, wellKnownBaseURL)
}

// bundledWellKnownDir reports the "well-known" directory next to the running
// executable (symlinks resolved), if there is one.
func bundledWellKnownDir() (string, bool) {
	exe, err := executable()
	if err != nil {
		return "", false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Join(filepath.Dir(exe), BundledWellKnownDirName)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", false
	}
	return dir, true
}

// FetchWellKnown downloads every well-known proto from baseURL into dir (skipping
// files already present) and fails unless all of them end up present and non-empty.
// It backs tcap-decode's hidden --fetch-well-known flag, which the image build uses to
// bundle the protos.
func FetchWellKnown(dir, baseURL string) error {
	if _, err := downloadWellKnown(dir, baseURL); err != nil {
		return err
	}
	for _, rel := range WellKnownFiles() {
		fi, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			return fmt.Errorf("missing after fetch: %s: %w", rel, err)
		}
		if fi.Size() == 0 {
			return fmt.Errorf("empty after fetch: %s", rel)
		}
	}
	return nil
}

func downloadWellKnown(dir, baseURL string) (string, error) {
	log.Printf("tcap-decode: setting up well-known protos in %s", dir)
	for _, relPath := range WellKnownFiles() {
		url := baseURL + wellKnownProtos[relPath]
		destFile := filepath.Join(dir, relPath)
		if _, err := os.Stat(destFile); err == nil {
			continue // already present
		}
		if err := os.MkdirAll(filepath.Dir(destFile), 0o755); err != nil {
			return "", fmt.Errorf("mkdir %s: %w", filepath.Dir(destFile), err)
		}
		log.Printf("tcap-decode: downloading %s from %s", relPath, url)
		if err := downloadWellKnownFile(url, destFile); err != nil {
			return "", fmt.Errorf("download %s: %w", relPath, err)
		}
		log.Printf("tcap-decode: downloaded %s", relPath)
	}
	return dir, nil
}

// downloadWellKnownFile writes url's body to dest via a temp file and a rename, so a
// failed download never leaves a partial file that a later run would skip as present.
func downloadWellKnownFile(url, dest string) error {
	resp, err := httpClient.Get(url) //nolint:gosec
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	f, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, copyErr := io.Copy(f, resp.Body)
	closeErr := f.Close()
	if copyErr == nil {
		copyErr = closeErr
	}
	if copyErr == nil {
		copyErr = os.Chmod(tmp, 0o644)
	}
	if copyErr == nil {
		copyErr = os.Rename(tmp, dest)
	}
	if copyErr != nil {
		os.Remove(tmp)
		return copyErr
	}
	return nil
}
