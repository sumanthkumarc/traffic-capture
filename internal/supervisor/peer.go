package supervisor

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// verifyPeerOwnership selects whether acceptOwned does the real procfs-based ownership
// check (peerOwnedByPID) or just accepts the first connection with a one-time warning
// (acceptFirstWithWarning). It starts at defaultVerifyPeerOwnership -- true only when
// peer_linux.go (not peer_other.go) was compiled in, i.e. only on an actual Linux
// build -- but, being a plain var rather than a const, tests on any platform can
// override it to force either path.
var verifyPeerOwnership = defaultVerifyPeerOwnership

// foreignConns counts connections acceptOwned rejected because they were not owned by
// the pid it was told to expect. It is printed on the stats line (run.go) and reset to
// 0 at the start of every Run, since a single process normally calls Run at most once
// but tests call it many times in the same binary.
var foreignConns atomic.Int64

// warnFallbackOnce prints acceptFirstWithWarning's warning at most once per process:
// every Run in a non-Linux build would otherwise hit it again.
var warnFallbackOnce sync.Once

// acceptOwned accepts connections on ln until one is owned by pid, closing every other
// ("foreign") connection immediately and counting it in foreignConns: the tcap debug
// container shares its network namespace with the target pod (and, with kubectl debug
// --target, its PID namespace too), so any process in either can dial our loopback
// listener, and the pipe from that child (ecapture, on either source) must
// only ever carry that specific child's own output. ln's deadline is set to deadline for
// the whole call (bounding every Accept attempted, not just the first) -- it does not
// replace the caller's own startup-timeout handling, which still applies independently.
// procRoot is the procfs root the ownership check reads from on Linux (Config.PeerProcFS,
// which falls back to Config.ProcFS, at every real call site -- never a package-level
// default, so a test can point it at a fake tree without touching global state). label
// names the listener in the rejection log line (e.g. "ecapture").
//
// On success, ln is closed before returning (no further connection is ever expected on
// it). On error -- deadline exceeded, or a genuine Accept failure -- ln is left open,
// exactly as a plain ln.Accept() call would, so the caller's existing cleanup keeps
// closing it itself.
func acceptOwned(ln net.Listener, pid int, deadline time.Time, procRoot, label string) (net.Conn, error) {
	if !verifyPeerOwnership {
		return acceptFirstWithWarning(ln, deadline)
	}

	setListenerDeadline(ln, deadline)

	for {
		conn, err := ln.Accept()
		if err != nil {
			return nil, err
		}

		owned, verr := peerOwnedByPID(procRoot, conn, pid)
		if verr == nil && owned {
			ln.Close()
			return conn, nil
		}

		foreignConns.Add(1)
		reason := "connection is not owned by the expected process"
		if verr != nil {
			reason = fmt.Sprintf("could not verify peer ownership: %v", verr)
		}
		fmt.Fprintf(os.Stderr, "tcap: rejected connection from %s on the %s listener: %s\n", conn.RemoteAddr(), label, reason)
		conn.Close()
	}
}

// acceptFirstWithWarning is acceptOwned's non-Linux fallback: peer identity can't be
// verified without /proc, so the first connection is trusted unconditionally.
func acceptFirstWithWarning(ln net.Listener, deadline time.Time) (net.Conn, error) {
	warnFallbackOnce.Do(func() {
		fmt.Fprintln(os.Stderr, "tcap: WARNING: peer verification for the ecapture listener is only implemented on Linux; accepting the first connection unchecked")
	})
	setListenerDeadline(ln, deadline)
	conn, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	ln.Close()
	return conn, nil
}

// setListenerDeadline applies deadline if ln supports it (every real net.Listener this
// package ever constructs -- a *net.TCPListener from net.Listen("tcp", ...) -- does).
func setListenerDeadline(ln net.Listener, deadline time.Time) {
	if d, ok := ln.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(deadline)
	}
}

// peerOwnedByPID reports whether the process pid holds the other end of conn, verified
// through procfs rooted at procRoot: conn's remote port (the peer's own local port) and
// local port (ours) are looked up in <procRoot>/net/tcp{,6} to find that peer socket's
// inode, and pid's fd table (<procRoot>/<pid>/fd, and <procRoot>/<pid>/task/*/fd since
// the thread that holds the fd need not be the pid's main thread) is searched for a
// "socket:[<inode>]" symlink to it.
func peerOwnedByPID(procRoot string, conn net.Conn, pid int) (bool, error) {
	local, ok1 := conn.LocalAddr().(*net.TCPAddr)
	remote, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return false, fmt.Errorf("not a TCP connection (local=%v remote=%v)", conn.LocalAddr(), conn.RemoteAddr())
	}

	inode, err := findSocketInode(procRoot, remote.Port, local.Port)
	if err != nil {
		return false, err
	}
	return pidHasSocketInode(procRoot, pid, inode)
}

// findSocketInode searches <procRoot>/net/tcp and <procRoot>/net/tcp6 for an
// established socket whose local port is wantLocalPort and remote port is
// wantRemotePort, returning its inode. On loopback that 4-tuple is unique at any given
// moment, so the IP half of each address (always 127.0.0.1 or ::1 here) is never
// decoded or checked.
func findSocketInode(procRoot string, wantLocalPort, wantRemotePort int) (string, error) {
	for _, rel := range []string{"net/tcp", "net/tcp6"} {
		inode, found, err := scanNetTCP(filepath.Join(procRoot, rel), wantLocalPort, wantRemotePort)
		if err != nil {
			return "", err
		}
		if found {
			return inode, nil
		}
	}
	return "", fmt.Errorf("no matching socket in %s/net/tcp{,6} (local=%d remote=%d)", procRoot, wantLocalPort, wantRemotePort)
}

// tcpStateEstablished is /proc/net/tcp{,6}'s "st" field value for ESTABLISHED (see
// include/net/tcp_states.h's TCP_ESTABLISHED = 1, printed in hex).
const tcpStateEstablished = "01"

// scanNetTCP scans one /proc/net/tcp{,6}-formatted file for an ESTABLISHED line whose
// local_address port is wantLocalPort and rem_address port is wantRemotePort, returning
// its inode field (column 10; see /proc/net/tcp's header: sl local_address rem_address
// st ... uid timeout inode). Only ESTABLISHED rows are considered: a listening socket
// (st LISTEN) can share the same local port across many accepted connections, and a
// TIME_WAIT/CLOSE_WAIT row can briefly share a 4-tuple with a socket that has since been
// reused for an unrelated connection, so matching on port alone without the state would
// risk attributing ownership to the wrong socket. A missing tcp6 file (common when IPv6
// is disabled) is not an error -- found is simply false.
func scanNetTCP(path string, wantLocalPort, wantRemotePort int) (inode string, found bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Scan() // header line
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if fields[3] != tcpStateEstablished {
			continue
		}
		localPort, ok1 := hexAddrPort(fields[1])
		remotePort, ok2 := hexAddrPort(fields[2])
		if !ok1 || !ok2 {
			continue
		}
		if localPort == wantLocalPort && remotePort == wantRemotePort {
			return fields[9], true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, err
	}
	return "", false, nil
}

// hexAddrPort parses a /proc/net/tcp{,6} "IP:PORT" field (hex IP, hex port) and returns
// just the port; the IP half is never used.
func hexAddrPort(addr string) (int, bool) {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(addr[i+1:], 16, 32)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

// pidHasSocketInode reports whether inode appears as a "socket:[<inode>]" fd symlink
// under <procRoot>/<pid>/fd or <procRoot>/<pid>/task/*/fd.
func pidHasSocketInode(procRoot string, pid int, inode string) (bool, error) {
	target := "socket:[" + inode + "]"
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))

	if ok, err := dirHasSocketLink(filepath.Join(pidDir, "fd"), target); err != nil {
		return false, err
	} else if ok {
		return true, nil
	}

	taskEntries, err := os.ReadDir(filepath.Join(pidDir, "task"))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	for _, task := range taskEntries {
		ok, err := dirHasSocketLink(filepath.Join(pidDir, "task", task.Name(), "fd"), target)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// dirHasSocketLink reports whether any entry in fdDir is a symlink reading exactly
// target.
func dirHasSocketLink(fdDir, target string) (bool, error) {
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	for _, e := range entries {
		link, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			continue // not every fd entry is a readable symlink; skip rather than fail
		}
		if link == target {
			return true, nil
		}
	}
	return false, nil
}
