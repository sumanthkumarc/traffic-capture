package cgroup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPathOf(t *testing.T) {
	tempDir := t.TempDir()
	pidDir := filepath.Join(tempDir, "12345")
	if err := os.MkdirAll(pidDir, 0755); err != nil {
		t.Fatal(err)
	}

	cgroupPath := filepath.Join(pidDir, "cgroup")
	content := `0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345.slice/cri-containerd-abc123.scope
`
	if err := os.WriteFile(cgroupPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	path, err := PathOf(tempDir, 12345)
	if err != nil {
		t.Fatalf("PathOf failed: %v", err)
	}

	expected := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345.slice/cri-containerd-abc123.scope"
	if path != expected {
		t.Errorf("PathOf: got %q, want %q", path, expected)
	}
}

func TestPathOfNoV2(t *testing.T) {
	tempDir := t.TempDir()
	pidDir := filepath.Join(tempDir, "12345")
	if err := os.MkdirAll(pidDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Create a cgroup file without 0:: line (v1 format)
	cgroupPath := filepath.Join(pidDir, "cgroup")
	content := `1:name=systemd:/kubepods.slice/kubepods-burstable.slice
`
	if err := os.WriteFile(cgroupPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := PathOf(tempDir, 12345)
	if err == nil {
		t.Error("PathOf: expected error for missing 0:: line")
	}
}

func TestCheckIsolation(t *testing.T) {
	tests := []struct {
		name    string
		self    string
		target  string
		wantErr bool
	}{
		{
			name:    "isolated scopes OK",
			self:    "/a/x.scope",
			target:  "/a/y.scope",
			wantErr: false,
		},
		{
			name:    "self equals target error",
			self:    "/a/x.scope",
			target:  "/a/x.scope",
			wantErr: true,
		},
		{
			name:    "target has self as prefix error",
			self:    "/a/x.scope",
			target:  "/a/x.scope/child",
			wantErr: true,
		},
		{
			name:    "self is root error",
			self:    "/",
			target:  "/a/x.scope",
			wantErr: true,
		},
		{
			name:    "self is empty error",
			self:    "",
			target:  "/a/x.scope",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckIsolation(tt.self, tt.target)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckIsolation: got error %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestHeadroomFinite(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Write memory files
	if err := os.WriteFile(filepath.Join(cgroupDir, "memory.max"), []byte("2671771648\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "memory.current"), []byte("1000000000\n"), 0644); err != nil {
		t.Fatal(err)
	}

	free, unlimited, err := Headroom(tempDir, "/kubepods/slice/pod.scope")
	if err != nil {
		t.Fatalf("Headroom failed: %v", err)
	}

	if unlimited {
		t.Errorf("Headroom: unlimited should be false")
	}
	if free != 1671771648 {
		t.Errorf("Headroom: got free %d, want 1671771648", free)
	}
}

func TestHeadroomUnlimited(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Write memory files
	if err := os.WriteFile(filepath.Join(cgroupDir, "memory.max"), []byte("max\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "memory.current"), []byte("1000000000\n"), 0644); err != nil {
		t.Fatal(err)
	}

	free, unlimited, err := Headroom(tempDir, "/kubepods/slice/pod.scope")
	if err != nil {
		t.Fatalf("Headroom failed: %v", err)
	}

	if !unlimited {
		t.Errorf("Headroom: unlimited should be true")
	}
	if free != 0 {
		t.Errorf("Headroom: got free %d, want 0 for unlimited", free)
	}
}

func TestApply(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice", "pod.scope")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Pre-create the files so we can write to them
	if err := os.WriteFile(filepath.Join(cgroupDir, "cpu.max"), []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgroupDir, "memory.max"), []byte(""), 0644); err != nil {
		t.Fatal(err)
	}

	err := Apply(tempDir, "/kubepods/slice/pod.scope", 0.5, 536870912)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	// Check cpu.max: 0.5 cores * 100000 = 50000
	cpuContent, err := os.ReadFile(filepath.Join(cgroupDir, "cpu.max"))
	if err != nil {
		t.Fatalf("Failed to read cpu.max: %v", err)
	}
	if !strings.Contains(string(cpuContent), "50000 100000") {
		t.Errorf("cpu.max: got %q, want to contain '50000 100000'", cpuContent)
	}

	// Check memory.max: 536870912 bytes
	memContent, err := os.ReadFile(filepath.Join(cgroupDir, "memory.max"))
	if err != nil {
		t.Fatalf("Failed to read memory.max: %v", err)
	}
	if !strings.Contains(string(memContent), "536870912") {
		t.Errorf("memory.max: got %q, want to contain '536870912'", memContent)
	}
}

func TestApplyInvalidCores(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice", "pod.scope")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	err := Apply(tempDir, "/kubepods/slice/pod.scope", 0, 536870912)
	if err == nil {
		t.Error("Apply: expected error for invalid cores <= 0")
	}
}

func TestApplyInvalidMemory(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice", "pod.scope")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	err := Apply(tempDir, "/kubepods/slice/pod.scope", 0.5, 0)
	if err == nil {
		t.Error("Apply: expected error for invalid memory <= 0")
	}
}

func TestApplyMissingFilesErrors(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice", "pod.scope")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Don't create cpu.max or memory.max files - Apply should fail
	err := Apply(tempDir, "/kubepods/slice/pod.scope", 0.5, 536870912)
	if err == nil {
		t.Error("Apply: expected error when cpu.max/memory.max files don't exist")
	}

	// Verify files were not created
	cpuPath := filepath.Join(cgroupDir, "cpu.max")
	memPath := filepath.Join(cgroupDir, "memory.max")

	if _, err := os.Stat(cpuPath); err == nil {
		t.Error("Apply: cpu.max should not have been created")
	}
	if _, err := os.Stat(memPath); err == nil {
		t.Error("Apply: memory.max should not have been created")
	}
}

func TestUsage(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice", "pod.scope")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Create cpu.stat file
	cpuStatContent := `usage_usec 12345678
user_usec 1000000
system_usec 500000
`
	if err := os.WriteFile(filepath.Join(cgroupDir, "cpu.stat"), []byte(cpuStatContent), 0644); err != nil {
		t.Fatal(err)
	}

	// Create memory.current file
	if err := os.WriteFile(filepath.Join(cgroupDir, "memory.current"), []byte("987654321\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cpuUsec, memBytes, err := Usage(tempDir, "/kubepods/slice/pod.scope")
	if err != nil {
		t.Fatalf("Usage failed: %v", err)
	}

	if cpuUsec != 12345678 {
		t.Errorf("Usage: got cpuUsec %d, want 12345678", cpuUsec)
	}
	if memBytes != 987654321 {
		t.Errorf("Usage: got memBytes %d, want 987654321", memBytes)
	}
}

func TestUsageMissingUsageUsecErrors(t *testing.T) {
	tempDir := t.TempDir()
	cgroupDir := filepath.Join(tempDir, "kubepods", "slice", "pod.scope")
	if err := os.MkdirAll(cgroupDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Create cpu.stat file without usage_usec line
	cpuStatContent := `user_usec 1000000
system_usec 500000
`
	if err := os.WriteFile(filepath.Join(cgroupDir, "cpu.stat"), []byte(cpuStatContent), 0644); err != nil {
		t.Fatal(err)
	}

	// Create memory.current file
	if err := os.WriteFile(filepath.Join(cgroupDir, "memory.current"), []byte("987654321\n"), 0644); err != nil {
		t.Fatal(err)
	}

	_, _, err := Usage(tempDir, "/kubepods/slice/pod.scope")
	if err == nil {
		t.Error("Usage: expected error when usage_usec line is missing")
	}
}

func TestParseMem(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
		wantErr  bool
	}{
		{"512Mi", 512 * 1024 * 1024, false},   // Binary mebibytes
		{"1Gi", 1024 * 1024 * 1024, false},    // Binary gigabytes
		{"256M", 256 * 1000 * 1000, false},    // Decimal megabytes
		{"1G", 1 * 1000 * 1000 * 1000, false}, // Decimal gigabytes
		{"1048576", 1048576, false},           // Plain bytes
		{"abc", 0, true},                      // Invalid
		{"0", 0, true},                        // Zero should error
		{"-1", 0, true},                       // Negative should error
		{"1K", 1000, false},                   // Decimal kilobytes
		{"1Ki", 1024, false},                  // Binary kibibytes
		{"100000000000000Gi", 0, true},        // Overflow: Gi value too large
		{"9223372036854775807K", 0, true},     // Overflow: K value too large
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseMem(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseMem(%q): got error %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.expected {
				t.Errorf("ParseMem(%q): got %d, want %d", tt.input, got, tt.expected)
			}
		})
	}
}

func TestSetOOMScoreAdj(t *testing.T) {
	tempDir := t.TempDir()
	pidDir := filepath.Join(tempDir, "12345")
	if err := os.MkdirAll(pidDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Pre-create the file
	oomPath := filepath.Join(pidDir, "oom_score_adj")
	if err := os.WriteFile(oomPath, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}

	err := SetOOMScoreAdj(tempDir, 12345, 1000)
	if err != nil {
		t.Fatalf("SetOOMScoreAdj failed: %v", err)
	}

	content, err := os.ReadFile(oomPath)
	if err != nil {
		t.Fatalf("Failed to read oom_score_adj: %v", err)
	}

	if !strings.Contains(string(content), "1000") {
		t.Errorf("oom_score_adj: got %q, want to contain '1000'", content)
	}
}
