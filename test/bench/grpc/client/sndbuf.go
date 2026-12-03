package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"syscall"
)

// writeStats counts a connection's write(2) calls and how many of them were short:
// the kernel took fewer bytes than the call offered.
type writeStats struct {
	calls, short atomic.Int64
}

// sndbufDialer returns a dial function for grpc.WithContextDialer whose sockets get
// SO_SNDBUF=n before connect (net.Dialer.Control). A tiny send buffer makes the
// kernel accept only part of a write larger than what it can queue (tcp_sendmsg
// returns less than it was asked to send), and the rest goes out as a new write --
// the short-write pattern test/grpc-e2e.sh's h2c-sndbuf mode exercises. Linux
// doubles the requested value and clamps it to net.core.wmem_min/max, so report is
// called once per connection with the effective value read back from the connected
// socket. Every connection's writes are counted in ws (see shortWriteConn).
func sndbufDialer(n int, report func(effective int), ws *writeStats) func(context.Context, string) (net.Conn, error) {
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, n)
		}); err != nil {
			return err
		}
		if serr != nil {
			return fmt.Errorf("setsockopt SO_SNDBUF=%d: %w", n, serr)
		}
		return nil
	}}
	return func(ctx context.Context, addr string) (net.Conn, error) {
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		tc, ok := conn.(*net.TCPConn)
		if !ok {
			conn.Close()
			return nil, fmt.Errorf("dial %s: got %T, want a TCP connection", addr, conn)
		}
		raw, err := tc.SyscallConn()
		if err != nil {
			conn.Close()
			return nil, err
		}
		eff, err := sndbufOf(raw)
		if err != nil {
			conn.Close()
			return nil, err
		}
		report(eff)
		return &shortWriteConn{TCPConn: tc, raw: raw, ws: ws}, nil
	}
}

// sndbufOf returns the socket's SO_SNDBUF as the kernel reports it (getsockopt).
func sndbufOf(raw syscall.RawConn) (int, error) {
	var v int
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		v, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	}); err != nil {
		return 0, err
	}
	if gerr != nil {
		return 0, fmt.Errorf("getsockopt SO_SNDBUF: %w", gerr)
	}
	return v, nil
}

// shortWriteConn is a TCP connection whose Write issues the write(2) calls itself (via
// the runtime poller, so deadlines and EAGAIN waits behave as usual) to count them:
// a call that writes less than it offered is short, and the remainder is offered
// again by the next call -- what the Go runtime does inside net.Conn.Write, made
// visible.
type shortWriteConn struct {
	*net.TCPConn
	raw syscall.RawConn
	ws  *writeStats
}

func (c *shortWriteConn) Write(b []byte) (int, error) {
	written := 0
	var werr error
	err := c.raw.Write(func(fd uintptr) bool {
		for written < len(b) {
			n, err := syscall.Write(int(fd), b[written:])
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.EAGAIN) {
				return false // wait until writable, then call again
			}
			if err != nil {
				werr = err
				return true
			}
			if n <= 0 {
				werr = io.ErrShortWrite
				return true
			}
			c.ws.calls.Add(1)
			if n < len(b)-written {
				c.ws.short.Add(1)
			}
			written += n
		}
		return true
	})
	if werr == nil {
		werr = err
	}
	if werr != nil {
		return written, &net.OpError{Op: "write", Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: werr}
	}
	return written, nil
}
