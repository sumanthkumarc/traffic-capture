package cgroup

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// PathOf extracts the cgroup v2 path from /proc/<pid>/cgroup.
// It looks for the "0::<path>" line and returns the path part.
// Returns an error if there is no cgroup v2 entry.
func PathOf(procRoot string, pid int) (string, error) {
	cgroupPath := filepath.Join(procRoot, strconv.Itoa(pid), "cgroup")
	file, err := os.Open(cgroupPath)
	if err != nil {
		return "", fmt.Errorf("open cgroup file: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "0::") {
			return line[3:], nil // Skip the "0::" prefix
		}
	}

	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan cgroup file: %w", err)
	}

	return "", fmt.Errorf("no cgroup v2 entry found (0:: line missing)")
}

// CheckIsolation verifies that self and target are properly isolated cgroups.
// It returns an error if:
// - self is empty
// - self is "/"
// - self equals target
// - target has self as a prefix (i.e., target is a child of self)
func CheckIsolation(self, target string) error {
	if self == "" {
		return fmt.Errorf("self cannot be empty")
	}

	cleanSelf := path.Clean(self)
	cleanTarget := path.Clean(target)

	if cleanSelf == "/" {
		return fmt.Errorf("self cannot be root cgroup")
	}

	if cleanSelf == cleanTarget {
		return fmt.Errorf("self and target must be different cgroups")
	}

	// Check if target is a child of self (target has self as prefix)
	if strings.HasPrefix(cleanTarget, cleanSelf+"/") {
		return fmt.Errorf("target cannot be a child of self cgroup")
	}

	return nil
}

// Headroom checks the memory headroom of the parent of the given cgroup.
// It reads memory.max and memory.current from the parent directory.
// Returns:
// - free: memory.max - memory.current (or 0 if unlimited, negative if current > max)
// - unlimited: true if memory.max is "max"
// - err: if file reading or parsing fails
func Headroom(fsRoot, self string) (free int64, unlimited bool, err error) {
	// Get the parent directory
	parent := path.Dir(self)

	// Read memory.max
	maxPath := filepath.Join(fsRoot, parent, "memory.max")
	maxContent, err := os.ReadFile(maxPath)
	if err != nil {
		return 0, false, fmt.Errorf("read memory.max: %w", err)
	}

	maxStr := strings.TrimSpace(string(maxContent))
	var max int64
	if maxStr == "max" {
		unlimited = true
		max = 0
	} else {
		max, err = strconv.ParseInt(maxStr, 10, 64)
		if err != nil {
			return 0, false, fmt.Errorf("parse memory.max: %w", err)
		}
	}

	// Read memory.current
	currentPath := filepath.Join(fsRoot, parent, "memory.current")
	currentContent, err := os.ReadFile(currentPath)
	if err != nil {
		return 0, false, fmt.Errorf("read memory.current: %w", err)
	}

	currentStr := strings.TrimSpace(string(currentContent))
	current, err := strconv.ParseInt(currentStr, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("parse memory.current: %w", err)
	}

	if unlimited {
		return 0, true, nil
	}

	free = max - current
	return free, false, nil
}

// Apply writes CPU and memory limits to the cgroup.
// cpuCores is multiplied by 100000 to get the quota (e.g., 0.5 -> 50000).
// memBytes is written directly to memory.max.
// Returns an error if cpuCores <= 0 or memBytes <= 0, or if writes fail.
func Apply(fsRoot, self string, cpuCores float64, memBytes int64) error {
	if cpuCores <= 0 {
		return fmt.Errorf("cpuCores must be positive")
	}
	if memBytes <= 0 {
		return fmt.Errorf("memBytes must be positive")
	}

	cpuQuota := int64(math.Round(cpuCores * 100000))
	cpuMaxContent := fmt.Sprintf("%d 100000\n", cpuQuota)

	cpuMaxPath := filepath.Join(fsRoot, self, "cpu.max")
	cpuFile, err := os.OpenFile(cpuMaxPath, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return fmt.Errorf("open cpu.max: %w", err)
	}
	_, err = cpuFile.WriteString(cpuMaxContent)
	cpuCloseErr := cpuFile.Close()
	if err != nil {
		return fmt.Errorf("write cpu.max: %w", err)
	}
	if cpuCloseErr != nil {
		return fmt.Errorf("close cpu.max: %w", cpuCloseErr)
	}

	memMaxContent := fmt.Sprintf("%d\n", memBytes)
	memMaxPath := filepath.Join(fsRoot, self, "memory.max")
	memFile, err := os.OpenFile(memMaxPath, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return fmt.Errorf("open memory.max: %w", err)
	}
	_, err = memFile.WriteString(memMaxContent)
	memCloseErr := memFile.Close()
	if err != nil {
		return fmt.Errorf("write memory.max: %w", err)
	}
	if memCloseErr != nil {
		return fmt.Errorf("close memory.max: %w", memCloseErr)
	}

	return nil
}

// Usage reads the current CPU and memory usage from the cgroup.
// CPU usage is taken from cpu.stat's usage_usec field (in microseconds).
// Memory usage is taken from memory.current (in bytes).
func Usage(fsRoot, self string) (cpuUsec int64, memBytes int64, err error) {
	// Read CPU usage from cpu.stat
	cpuStatPath := filepath.Join(fsRoot, self, "cpu.stat")
	cpuStatContent, err := os.ReadFile(cpuStatPath)
	if err != nil {
		return 0, 0, fmt.Errorf("read cpu.stat: %w", err)
	}

	found := false
	scanner := bufio.NewScanner(strings.NewReader(string(cpuStatContent)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "usage_usec ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				cpuUsec, err = strconv.ParseInt(parts[1], 10, 64)
				if err != nil {
					return 0, 0, fmt.Errorf("parse usage_usec: %w", err)
				}
				found = true
			}
			break
		}
	}

	if !found {
		return 0, 0, fmt.Errorf("usage_usec not found in cpu.stat")
	}

	// Read memory usage from memory.current
	memCurrentPath := filepath.Join(fsRoot, self, "memory.current")
	memCurrentContent, err := os.ReadFile(memCurrentPath)
	if err != nil {
		return 0, 0, fmt.Errorf("read memory.current: %w", err)
	}

	memStr := strings.TrimSpace(string(memCurrentContent))
	memBytes, err = strconv.ParseInt(memStr, 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("parse memory.current: %w", err)
	}

	return cpuUsec, memBytes, nil
}

// SetOOMScoreAdj writes the OOM score adjustment value for a process.
// The value is written to /proc/<pid>/oom_score_adj.
func SetOOMScoreAdj(procRoot string, pid, v int) error {
	oomPath := filepath.Join(procRoot, strconv.Itoa(pid), "oom_score_adj")
	content := fmt.Sprintf("%d\n", v)
	if err := os.WriteFile(oomPath, []byte(content), 0); err != nil {
		return fmt.Errorf("write oom_score_adj: %w", err)
	}
	return nil
}

// ParseMem parses a memory value with optional binary or decimal suffixes.
// Supported formats:
// - Binary suffixes (1024-based): Ki, Mi, Gi
// - Decimal suffixes (1000-based): K, M, G
// - Plain integer: bytes
// Returns an error for zero, negative values, invalid formats, or overflow.
func ParseMem(s string) (int64, error) {
	s = strings.TrimSpace(s)

	if s == "" {
		return 0, fmt.Errorf("empty memory value")
	}

	// Check for binary suffixes (1024-based)
	if strings.HasSuffix(s, "Ki") {
		numStr := s[:len(s)-2]
		num, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse Ki value: %w", err)
		}
		if num <= 0 {
			return 0, fmt.Errorf("memory value must be positive")
		}
		if num > math.MaxInt64/1024 {
			return 0, fmt.Errorf("overflow: Ki value too large")
		}
		result := num * 1024
		return result, nil
	}
	if strings.HasSuffix(s, "Mi") {
		numStr := s[:len(s)-2]
		num, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse Mi value: %w", err)
		}
		if num <= 0 {
			return 0, fmt.Errorf("memory value must be positive")
		}
		if num > math.MaxInt64/(1024*1024) {
			return 0, fmt.Errorf("overflow: Mi value too large")
		}
		result := num * 1024 * 1024
		return result, nil
	}
	if strings.HasSuffix(s, "Gi") {
		numStr := s[:len(s)-2]
		num, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse Gi value: %w", err)
		}
		if num <= 0 {
			return 0, fmt.Errorf("memory value must be positive")
		}
		if num > math.MaxInt64/(1024*1024*1024) {
			return 0, fmt.Errorf("overflow: Gi value too large")
		}
		result := num * 1024 * 1024 * 1024
		return result, nil
	}

	// Check for decimal suffixes (1000-based)
	if strings.HasSuffix(s, "K") {
		numStr := s[:len(s)-1]
		num, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse K value: %w", err)
		}
		if num <= 0 {
			return 0, fmt.Errorf("memory value must be positive")
		}
		if num > math.MaxInt64/1000 {
			return 0, fmt.Errorf("overflow: K value too large")
		}
		result := num * 1000
		return result, nil
	}
	if strings.HasSuffix(s, "M") {
		numStr := s[:len(s)-1]
		num, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse M value: %w", err)
		}
		if num <= 0 {
			return 0, fmt.Errorf("memory value must be positive")
		}
		if num > math.MaxInt64/(1000*1000) {
			return 0, fmt.Errorf("overflow: M value too large")
		}
		result := num * 1000 * 1000
		return result, nil
	}
	if strings.HasSuffix(s, "G") {
		numStr := s[:len(s)-1]
		num, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse G value: %w", err)
		}
		if num <= 0 {
			return 0, fmt.Errorf("memory value must be positive")
		}
		if num > math.MaxInt64/(1000*1000*1000) {
			return 0, fmt.Errorf("overflow: G value too large")
		}
		result := num * 1000 * 1000 * 1000
		return result, nil
	}

	// Plain integer (bytes)
	num, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse memory value: %w", err)
	}

	if num <= 0 {
		return 0, fmt.Errorf("memory value must be positive")
	}

	return num, nil
}
