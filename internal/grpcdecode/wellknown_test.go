package grpcdecode

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// noNetwork points the well-known download base at a server that fails the test on
// any request, so a test can prove nothing was downloaded.
func noNetwork(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected well-known download: %s", r.URL.Path)
		http.Error(w, "no network in this test", http.StatusTeapot)
	}))
	t.Cleanup(srv.Close)
	old := wellKnownBaseURL
	wellKnownBaseURL = srv.URL
	t.Cleanup(func() { wellKnownBaseURL = old })
}

// fakeExecutable makes executable() report a binary inside a fresh temp dir and
// returns that dir.
func fakeExecutable(t *testing.T) string {
	t.Helper()
	// Resolved, since ResolveWellKnown resolves the executable's symlinks (on macOS the
	// temp dir is under the /var -> /private/var symlink).
	binDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(binDir, "tcap-decode")
	if err := os.WriteFile(exe, []byte("#!/bin/true\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := executable
	executable = func() (string, error) { return exe, nil }
	t.Cleanup(func() { executable = old })
	return binDir
}

// TestResolveWellKnownNextToExecutable: with --well-known-path unset, a well-known/ dir
// next to the running executable (the image layout, /opt/tcap/well-known) is used as
// is and nothing is downloaded; an explicit --well-known-path still wins over it.
func TestResolveWellKnownNextToExecutable(t *testing.T) {
	noNetwork(t)
	binDir := fakeExecutable(t)
	bundled := filepath.Join(binDir, "well-known")
	for _, rel := range WellKnownFiles() {
		p := filepath.Join(bundled, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("syntax = \"proto3\";\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := ResolveWellKnown("")
	if err != nil {
		t.Fatalf("ResolveWellKnown(\"\"): %v", err)
	}
	if got != bundled {
		t.Fatalf("ResolveWellKnown(\"\") = %q, want the dir next to the executable %q", got, bundled)
	}

	explicit := t.TempDir()
	got, err = ResolveWellKnown(explicit)
	if err != nil {
		t.Fatalf("ResolveWellKnown(explicit): %v", err)
	}
	if got != explicit {
		t.Fatalf("ResolveWellKnown(%q) = %q, want the explicit dir", explicit, got)
	}
}

// TestWellKnownFilesList pins the bundled set: the image build copies exactly these.
func TestWellKnownFilesList(t *testing.T) {
	files := WellKnownFiles()
	if len(files) != 11 {
		t.Fatalf("WellKnownFiles() has %d entries, want 11: %v", len(files), files)
	}
	for i := 1; i < len(files); i++ {
		if files[i-1] >= files[i] {
			t.Fatalf("WellKnownFiles() not sorted/unique at %d: %v", i, files)
		}
	}
}
