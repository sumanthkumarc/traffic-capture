// blockedreads holds N server threads blocked in read(2) on blocking TCP sockets
// (each one sits inside tcp_recvmsg), then writes one 16-byte synthetic message to
// every connection and prints how many reads completed. test/blocked-readers.sh uses
// it to show the kretprobe return-slot limit of ecapture tcp's kprobe route
// (docs/issues/0004): with more blocked readers than slots, the kprobe route emits
// fewer READ events than reads completed; the fexit route emits all of them.
// Binds 127.0.0.1 only. Linux only (raw syscalls, so Go's netpoller does not make
// the reads non-blocking).
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	n := flag.Int("n", 200, "connections, one blocked reader thread each")
	port := flag.Int("port", 19500, "listen port on 127.0.0.1")
	settle := flag.Duration("settle", 3*time.Second, "wait after the last connect before writing, so every reader is blocked")
	timeout := flag.Duration("timeout", 60*time.Second, "give up after this long: print the partial count and exit 2")
	flag.Parse()

	var reads atomic.Int64
	time.AfterFunc(*timeout, func() {
		fmt.Printf("connections=%d reads_completed=%d timeout=%s\n", *n, reads.Load(), *timeout)
		os.Exit(2)
	})

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		fail(err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: *port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		fail(err)
	}
	if err := syscall.Listen(fd, 1024); err != nil {
		fail(err)
	}

	var wg sync.WaitGroup
	wg.Add(*n)
	go func() {
		for i := 0; i < *n; i++ {
			cfd, _, err := syscall.Accept(fd)
			if err != nil {
				fail(err)
			}
			go func(cfd int) {
				defer wg.Done()
				// One OS thread per reader: a blocking read(2) holds it inside tcp_recvmsg.
				runtime.LockOSThread()
				buf := make([]byte, 64)
				if k, err := syscall.Read(cfd, buf); err == nil && k > 0 {
					reads.Add(1)
				}
				syscall.Close(cfd)
			}(cfd)
		}
	}()

	conns := make([]net.Conn, *n)
	for i := range conns {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
		if err != nil {
			fail(err)
		}
		conns[i] = c
	}
	time.Sleep(*settle)
	for _, c := range conns {
		_, _ = c.Write([]byte("0123456789abcdef"))
	}
	wg.Wait()
	for _, c := range conns {
		c.Close()
	}
	fmt.Printf("connections=%d reads_completed=%d\n", *n, reads.Load())
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "blockedreads:", err)
	os.Exit(1)
}
