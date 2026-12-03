package supervisor

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
)

// The SIGKILL fallback must reach the child's whole process group, so a
// grandchild it spawned (sharing its group) doesn't outlive it.
func TestWaitOrKillKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	cmd := exec.Command("/bin/sh", "-c", `sleep 300 & echo $! > "$0"; wait`, pidFile)
	cmd.SysProcAttr = sysProcAttr()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	w := waitFor(cmd, nil)

	var gpid int
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, err := os.ReadFile(pidFile); err == nil && strings.HasSuffix(string(b), "\n") {
			gpid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("grandchild pid never written")
		}
		time.Sleep(10 * time.Millisecond)
	}

	waitOrKill(w, cmd, 100*time.Millisecond)

	deadline = time.Now().Add(5 * time.Second)
	for {
		err := syscall.Kill(gpid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(gpid, syscall.SIGKILL)
			t.Fatalf("grandchild %d still alive after waitOrKill (kill(0) = %v)", gpid, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The stop graces: ecapture 10s, the sinks' Close 10s.
func TestStopGraces(t *testing.T) {
	if ecaptureStopGrace != 10*time.Second {
		t.Errorf("ecaptureStopGrace = %s, want 10s", ecaptureStopGrace)
	}
	if sinkCloseGrace != 10*time.Second {
		t.Errorf("sinkCloseGrace = %s, want 10s", sinkCloseGrace)
	}
}

// ecapture gets GOMEMLIMIT at 60% of --mem-limit, in MiB.
func TestChildGOMEMLIMIT(t *testing.T) {
	c := Config{MemLimit: 512 * 1024 * 1024}
	last := func(env []string) string { return env[len(env)-1] }
	if got, want := last(ecaptureEnv(c)), "GOMEMLIMIT=307MiB"; got != want {
		t.Errorf("ecapture env: got %q, want %q", got, want)
	}
}

// The dst IP set comes only from "dst filter added" logs, deduplicated in
// first-seen order, from either the "ip" (--dst-host) or "dst" (--dst) field.
func TestDstIPSet(t *testing.T) {
	var d dstIPSet
	if got := d.String(); got != "none" {
		t.Errorf("empty set: got %q, want none", got)
	}
	d.observe("dst filter added", []adapter.LogField{{Key: "host", Value: "h"}, {Key: "ip", Value: "10.0.0.2"}})
	d.observe("dst filter added", []adapter.LogField{{Key: "dst", Value: "10.0.0.1:443"}})
	d.observe("dst filter added", []adapter.LogField{{Key: "ip", Value: "10.0.0.2"}})
	d.observe("dst filter put failed", []adapter.LogField{{Key: "ip", Value: "10.0.0.9"}})
	if got, want := d.String(), "10.0.0.2, 10.0.0.1:443"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := formatLogLine("info", "dst filter added", []adapter.LogField{{Key: "host", Value: "h"}, {Key: "ip", Value: "10.0.0.2"}}), "info dst filter added host=h ip=10.0.0.2"; got != want {
		t.Errorf("formatLogLine: got %q, want %q", got, want)
	}
}
