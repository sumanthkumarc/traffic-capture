package supervisor

// This file is deliberately `package supervisor` (not `supervisor_test`): it exercises
// acceptOwned's unexported ownership-verification machinery (procRoot,
// verifyPeerOwnership, foreignConns) directly.
//
// peer_linux.go is named with the "_linux" suffix Go treats as an implicit
// GOOS=linux build constraint, so it is never part of this binary on a non-Linux host
// -- but the procfs-parsing logic it would otherwise gate is pure file/string parsing
// (peer.go), with no actual Linux-only syscalls, so these tests force
// verifyPeerOwnership to true and pass acceptOwned a fake tree built under
// t.TempDir() as its procRoot argument, exercising the real check on any OS, this dev
// machine included.

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// withFakeProcfs returns a fresh fake procfs tree root and forces verifyPeerOwnership
// to true for the duration of the test (restoring it via t.Cleanup), so the real
// ownership check -- normally only compiled in on Linux -- runs regardless of the host
// OS actually running this test. acceptOwned
// takes its procfs root as a parameter now (sourced from Config.PeerProcFS, which
// defaults to Config.ProcFS, at every real call site), rather than through a
// package-level var that duplicated Config.ProcFS, so
// a test passes the returned root straight to acceptOwned instead of mutating global
// state.
func withFakeProcfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	origVerify := verifyPeerOwnership
	verifyPeerOwnership = true
	t.Cleanup(func() { verifyPeerOwnership = origVerify })
	return root
}

// writeFakeEstablished records one ESTABLISHED socket in <root>/net/tcp (the peer's
// local port is localPort, our own listener's port is remotePort) and makes it visible
// as an fd symlink under pid's fd table -- the minimal fake procfs shape
// peerOwnedByPID needs to attribute that connection to pid. underTask nests the
// symlink under task/<pid>/fd instead of fd directly, exercising that fallback path.
func writeFakeEstablished(t *testing.T, root string, localPort, remotePort, pid int, inode string, underTask bool) {
	t.Helper()

	tcpPath := filepath.Join(root, "net", "tcp")
	if err := os.MkdirAll(filepath.Dir(tcpPath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(tcpPath), err)
	}
	existing, _ := os.ReadFile(tcpPath)
	if len(existing) == 0 {
		existing = []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	}
	line := fmt.Sprintf("   0: 0100007F:%04X 0100007F:%04X 01 00000000:00000000 00:00000000 00000000     0        0 %s 1 0000000000000000 100 0 0 10 0\n",
		localPort, remotePort, inode)
	if err := os.WriteFile(tcpPath, append(existing, []byte(line)...), 0o644); err != nil {
		t.Fatalf("write %s: %v", tcpPath, err)
	}

	fdDir := filepath.Join(root, strconv.Itoa(pid), "fd")
	if underTask {
		fdDir = filepath.Join(root, strconv.Itoa(pid), "task", strconv.Itoa(pid), "fd")
	}
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", fdDir, err)
	}
	if err := os.Symlink("socket:["+inode+"]", filepath.Join(fdDir, "3")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
}

// reserveLoopbackPort hands back a currently-free 127.0.0.1 port, by briefly listening
// on one and closing it -- the same technique run_test.go's freePort uses for
// EcapturePort.
func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveLoopbackPort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// dialFromPort dials addr from a chosen local port, so the test can know -- and record
// into the fake procfs tree -- the exact 4-tuple the server side will see, before the
// connection is ever made.
func dialFromPort(localPort int, addr string) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPort}}
	return d.Dial("tcp", addr)
}

func TestListenerAcceptsOwnedPeer(t *testing.T) {
	root := withFakeProcfs(t)
	foreignConns.Store(0)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	serverPort := ln.Addr().(*net.TCPAddr).Port

	const ownerPID = 4242
	clientPort := reserveLoopbackPort(t)
	writeFakeEstablished(t, root, clientPort, serverPort, ownerPID, "900001", false)

	dialErrCh := make(chan error, 1)
	go func() {
		conn, err := dialFromPort(clientPort, ln.Addr().String())
		if conn != nil {
			defer conn.Close()
		}
		dialErrCh <- err
	}()

	conn, err := acceptOwned(ln, ownerPID, time.Now().Add(3*time.Second), root, "test")
	if err != nil {
		t.Fatalf("acceptOwned: %v", err)
	}
	defer conn.Close()
	if err := <-dialErrCh; err != nil {
		t.Fatalf("dial: %v", err)
	}
	if got := conn.RemoteAddr().(*net.TCPAddr).Port; got != clientPort {
		t.Errorf("accepted conn remote port = %d, want %d (the owned peer)", got, clientPort)
	}
	if n := foreignConns.Load(); n != 0 {
		t.Errorf("foreignConns = %d, want 0", n)
	}
}

// TestListenerRejectsForeignPeer: a foreign connection (owned by a different pid, via
// the fake procfs tree) arrives first; acceptOwned must close it, count it, and keep
// waiting -- then accept and return the owned connection that follows. The owned
// connection is recorded under task/<pid>/fd (rather than fd directly) to also
// exercise that lookup path.
func TestListenerRejectsForeignPeer(t *testing.T) {
	root := withFakeProcfs(t)
	foreignConns.Store(0)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	serverPort := ln.Addr().(*net.TCPAddr).Port

	const ownerPID = 4242
	const foreignPID = 9999

	foreignPort := reserveLoopbackPort(t)
	writeFakeEstablished(t, root, foreignPort, serverPort, foreignPID, "900002", false)

	ownedPort := reserveLoopbackPort(t)
	writeFakeEstablished(t, root, ownedPort, serverPort, ownerPID, "900003", true)

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan acceptResult, 1)
	go func() {
		conn, err := acceptOwned(ln, ownerPID, time.Now().Add(5*time.Second), root, "test")
		acceptCh <- acceptResult{conn, err}
	}()

	foreignConn, err := dialFromPort(foreignPort, ln.Addr().String())
	if err != nil {
		t.Fatalf("dial foreign: %v", err)
	}

	// Confirm acceptOwned closed it (rather than us racing ahead) before dialing the
	// owned connection, so the two are strictly ordered as the test needs: foreign
	// first, then owned.
	foreignConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := foreignConn.Read(buf); err == nil {
		t.Fatalf("expected the foreign connection to be closed by acceptOwned, got data instead")
	}
	foreignConn.Close()

	ownedConn, err := dialFromPort(ownedPort, ln.Addr().String())
	if err != nil {
		t.Fatalf("dial owned: %v", err)
	}
	defer ownedConn.Close()

	res := <-acceptCh
	if res.err != nil {
		t.Fatalf("acceptOwned: %v", res.err)
	}
	defer res.conn.Close()
	if got := res.conn.RemoteAddr().(*net.TCPAddr).Port; got != ownedPort {
		t.Errorf("accepted conn remote port = %d, want %d (the owned peer)", got, ownedPort)
	}
	if n := foreignConns.Load(); n != 1 {
		t.Errorf("foreignConns = %d, want 1", n)
	}
}

// TestScanNetTCPIgnoresNonEstablished:
// scanNetTCP must only match ESTABLISHED rows (st == "01"). A LISTEN row (st "0A") can
// share a local port across every connection accepted on it, and a lingering
// TIME_WAIT/CLOSE_WAIT row can briefly share a 4-tuple with a socket that has since
// been reused, so matching on the port pair alone -- without checking state -- could
// attribute a connection to the wrong socket (and so the wrong pid).
func TestScanNetTCPIgnoresNonEstablished(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tcp")
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

	// A LISTEN row claiming the exact local/remote ports under test, with a
	// deliberately wrong inode: if scanNetTCP ignored state, it would wrongly return
	// this row's inode instead of reporting "not found".
	listenRow := fmt.Sprintf("   0: 0100007F:%04X 0100007F:%04X 0A 00000000:00000000 00:00000000 00000000     0        0 %s 1 0000000000000000 100 0 0 10 0\n",
		5001, 5002, "999999")
	if err := os.WriteFile(path, []byte(header+listenRow), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}

	if _, found, err := scanNetTCP(path, 5001, 5002); err != nil {
		t.Fatalf("scanNetTCP: %v", err)
	} else if found {
		t.Errorf("scanNetTCP matched a non-ESTABLISHED (LISTEN) row")
	}

	// The same ports, now also present as an ESTABLISHED row: that one must match.
	establishedRow := fmt.Sprintf("   1: 0100007F:%04X 0100007F:%04X 01 00000000:00000000 00:00000000 00000000     0        0 %s 1 0000000000000000 100 0 0 10 0\n",
		5001, 5002, "123456")
	if err := os.WriteFile(path, []byte(header+listenRow+establishedRow), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	inode, found, err := scanNetTCP(path, 5001, 5002)
	if err != nil {
		t.Fatalf("scanNetTCP: %v", err)
	}
	if !found || inode != "123456" {
		t.Errorf("scanNetTCP: got found=%v inode=%q, want found=true inode=123456", found, inode)
	}
}

// TestAcceptOwnedFallbackAcceptsFirstConnection: with verifyPeerOwnership false (the
// peer_other.go build's default), acceptOwned must behave like a plain, unchecked
// Accept -- it has no way to tell foreign and owned connections apart.
func TestAcceptOwnedFallbackAcceptsFirstConnection(t *testing.T) {
	origVerify := verifyPeerOwnership
	verifyPeerOwnership = false
	t.Cleanup(func() { verifyPeerOwnership = origVerify })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			conn.Close()
		}
	}()

	conn, err := acceptOwned(ln, os.Getpid(), time.Now().Add(3*time.Second), "/proc", "test")
	if err != nil {
		t.Fatalf("acceptOwned: %v", err)
	}
	conn.Close()
}
