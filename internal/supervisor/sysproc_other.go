//go:build !linux

package supervisor

import "syscall"

// sysProcAttr puts each child in its own process group (see sysproc_linux.go).
// Pdeathsig is Linux-only; non-Linux builds (used for local/test runs only, never the
// production debug image) skip it.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid: true,
	}
}
