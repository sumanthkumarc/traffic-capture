//go:build linux

package main

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

// sndbufSlack allows for the kernel's own rounding on top of Linux's doubling of
// the requested SO_SNDBUF.
const sndbufSlack = 1024

// TestSndbufFlagSetsOption dials a local listener through the -sndbuf dialer and
// reads SO_SNDBUF back from the connected socket: Linux doubles the requested value
// (and clamps it to net.core.wmem_min/max), so the effective value is at most twice
// the request plus slack, and the dialer reports exactly what getsockopt returns.
// 4096 is below a TCP socket's untouched default (tcp_wmem[1], 16 KiB), so it also
// fails if the option is never applied.
func TestSndbufFlagSetsOption(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	for _, req := range []int{16384, 4096} {
		var reported []int
		dial := sndbufDialer(req, func(effective int) { reported = append(reported, effective) }, &writeStats{})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := dial(ctx, ln.Addr().String())
		cancel()
		if err != nil {
			t.Fatalf("-sndbuf %d: dial: %v", req, err)
		}
		got := getSndbuf(t, conn)
		conn.Close()
		t.Logf("-sndbuf %d: effective SO_SNDBUF=%d", req, got)

		if got <= 0 || got > 2*req+sndbufSlack {
			t.Errorf("-sndbuf %d: effective SO_SNDBUF=%d, want in (0, %d]", req, got, 2*req+sndbufSlack)
		}
		if len(reported) != 1 || reported[0] != got {
			t.Errorf("-sndbuf %d: dialer reported %v, want exactly [%d] (getsockopt)", req, reported, got)
		}
	}
}

func getSndbuf(t *testing.T, conn net.Conn) int {
	t.Helper()
	sc, ok := conn.(syscall.Conn)
	if !ok {
		t.Fatalf("%T has no raw socket", conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		v, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	}); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return v
}

// TestShortWritesCounted writes 1 MiB through a -sndbuf 4096 connection to a peer
// that only starts reading after a pause, so the kernel must accept less than asked
// (tcp_sendmsg returns short) and the rest goes out as further write calls: the
// dialer's connections count both, and every byte still arrives, in order.
func TestShortWritesCounted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const total = 1 << 20
	payload := deterministicPayload(total, 7)
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		time.Sleep(200 * time.Millisecond)
		buf := make([]byte, 0, total)
		tmp := make([]byte, 64*1024)
		for len(buf) < total {
			n, err := c.Read(tmp)
			buf = append(buf, tmp[:n]...)
			if err != nil {
				break
			}
		}
		got <- buf
	}()

	var ws writeStats
	dial := sndbufDialer(4096, func(int) {}, &ws)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := dial(ctx, ln.Addr().String())
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Write(payload)
	conn.Close()
	if err != nil || n != total {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, total)
	}
	recv := <-got
	if string(recv) != string(payload) {
		t.Fatalf("peer received %d bytes, not the %d written (or not in order)", len(recv), total)
	}
	calls, short := ws.calls.Load(), ws.short.Load()
	t.Logf("1 MiB through -sndbuf 4096: write calls=%d short=%d", calls, short)
	if short == 0 || calls <= short {
		t.Errorf("write calls=%d short=%d, want short > 0 and calls > short (the last call completes the write)", calls, short)
	}
}
