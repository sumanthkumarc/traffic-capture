//go:build linux

package supervisor

import "syscall"

// sysProcAttr puts each child in its own process group, so a terminal Ctrl-C (which
// targets the foreground process group) reaches only the supervisor, never ecapture
// directly; the supervisor runs its own ordered shutdown instead. Pdeathsig
// ensures that if the supervisor itself is SIGKILLed, the child is killed too rather
// than being reparented to the app's PID 1 (which does not reap children).
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
}
