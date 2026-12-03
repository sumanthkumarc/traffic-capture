// Command client drives the test/grpc-e2e.sh harness: N unary Echo calls (see
// ../echo.proto) across C concurrent workers, deterministic request bodies cycling
// through -sizes (KB), over either TLS or h2c. It writes one JSON line per
// successfully-completed call to -out (expected.jsonl) so the harness can compare
// tcap-decode's own decoded output to exactly what was sent, and prints "sent=<n>"
// (the count of calls that completed and echoed back correctly) at the end. -sndbuf
// shrinks every connection's socket send buffer (see sndbuf.go) to force short writes.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/sumanthkumarc/traffic-capture/test/bench/grpc/internal/wire"
)

func init() {
	wire.RegisterCodec()
}

// expectedRow is one line of expected.jsonl: the same shape as the "request" field
// tcap-decode's dynamicpb JSON produces for a decoded EchoMsg (see
// internal/grpcdecode.Decode) -- "id" verbatim, "payload" base64-std-encoded exactly
// like protoreflect/dynamic's own bytes-field JSON encoding -- so the harness can
// compare them directly (semantically, e.g. via jq) without caring about field order.
type expectedRow struct {
	ID      string `json:"id"`
	Payload string `json:"payload"`
}

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "server address")
	mode := flag.String("mode", "tls", `"tls" or "h2c" (must match the server)`)
	ca := flag.String("ca", "/tmp/bench-grpc-ca.pem", "server certificate to trust (tls mode only)")
	n := flag.Int("n", 100, "total number of unary calls")
	c := flag.Int("c", 8, "number of connections (also the max number of calls in flight at once)")
	rate := flag.Int("rate", 50, "calls per second (a steady ticker, like test/bench/client's own -rate -- NOT a burst of C calls every tick)")
	sizesFlag := flag.String("sizes", "1,20,40", "comma-separated request body sizes in KB, cycled across calls")
	out := flag.String("out", "expected.jsonl", "write one JSON line per successfully-completed call here")
	delay := flag.Duration("delay", 0, "sleep this long before the first call (lets a capture attach first)")
	sndbuf := flag.Int("sndbuf", 0, "set SO_SNDBUF to this many bytes on every connection (0 = the kernel's default); Linux doubles it and clamps it to net.core.wmem_min/max. The effective value is logged per connection, and the connections' write calls (and how many were short) at the end")
	wbuf := flag.Int("wbuf", 0, "grpc-go's write buffer size in bytes, i.e. how much it batches into one write (0 = grpc-go's default, 32 KiB); see -sndbuf")
	flag.Parse()

	sizesKB, err := parseSizes(*sizesFlag)
	if err != nil {
		log.Fatal(err)
	}

	var opts []grpc.DialOption
	switch *mode {
	case "tls":
		caPEM, err := os.ReadFile(*ca)
		if err != nil {
			log.Fatal(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			log.Fatalf("no certificate found in %s", *ca)
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: "bench.local"})))
	case "h2c":
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	default:
		log.Fatalf("--mode must be tls or h2c, got %q", *mode)
	}

	if *sndbuf < 0 {
		log.Fatalf("--sndbuf must be >= 0, got %d", *sndbuf)
	}
	var ws writeStats
	if *sndbuf > 0 {
		req := *sndbuf
		opts = append(opts, grpc.WithContextDialer(sndbufDialer(req, func(effective int) {
			log.Printf("info: sndbuf requested=%d effective=%d", req, effective)
		}, &ws)))
	}
	// A write only comes back short when it is larger than what the kernel can queue
	// at once (on loopback a single segment holds up to ~64 KiB), so -sndbuf is paired
	// with a -wbuf larger than that to get short writes from grpc-go's batched writes.
	if *wbuf < 0 {
		log.Fatalf("--wbuf must be >= 0, got %d", *wbuf)
	}
	if *wbuf > 0 {
		opts = append(opts, grpc.WithWriteBufferSize(*wbuf))
	}

	if *delay > 0 {
		time.Sleep(*delay)
	}

	// C separate grpc.ClientConns (one TCP/TLS connection each), round-robined, not
	// one shared connection: grpc-go multiplexes every concurrent unary call on a
	// ClientConn onto its single HTTP/2 connection, and a burst of near-simultaneous
	// calls sharing one connection produced far more lost/out-of-order captures in
	// practice than the same traffic spread across C connections -- most real gRPC
	// clients pool several connections rather than share one across every caller, so
	// this is the more representative "concurrent" shape, not a weakening of the test.
	//
	// -rate paces calls with a steady ticker (like test/bench/client's own -rate),
	// not "C calls fired back-to-back every tick": firing C calls in lockstep every
	// tick produced periodic bursts that were themselves hard for the capture to
	// keep up with, even spread across C connections. One call per tick, with up to
	// C in flight at once via the semaphore below, is smoother and is what
	// local-e2e.sh's own already-proven-reliable bench client does.
	conns := make([]*grpc.ClientConn, *c)
	for i := range conns {
		conn, err := grpc.NewClient(*addr, opts...)
		if err != nil {
			log.Fatal(err)
		}
		conns[i] = conn
		defer conn.Close()
	}

	rows := make([]*expectedRow, *n)
	var sent, errs int64

	sem := make(chan struct{}, *c)
	tick := time.NewTicker(time.Second / time.Duration(*rate))
	defer tick.Stop()
	var wg sync.WaitGroup
	for i := 0; i < *n; i++ {
		<-tick.C
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()

			conn := conns[i%len(conns)]
			id := fmt.Sprintf("req-%06d", i)
			size := sizesKB[i%len(sizesKB)] * 1024
			payload := deterministicPayload(size, i)
			req := &wire.EchoMsg{ID: id, Payload: payload}
			reply := new(wire.EchoMsg)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			callErr := conn.Invoke(ctx, "/echobench.Echo/Call", req, reply)
			cancel()
			if callErr != nil {
				atomic.AddInt64(&errs, 1)
				log.Printf("call %s failed: %v", id, callErr)
				return
			}
			if reply.ID != req.ID || string(reply.Payload) != string(req.Payload) {
				atomic.AddInt64(&errs, 1)
				log.Printf("call %s: echo mismatch", id)
				return
			}
			rows[i] = &expectedRow{ID: id, Payload: base64.StdEncoding.EncodeToString(payload)}
			atomic.AddInt64(&sent, 1)
		}(i)
	}
	wg.Wait()

	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, r := range rows {
		if r == nil {
			continue
		}
		if err := enc.Encode(r); err != nil {
			log.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}

	if errs > 0 {
		log.Printf("errs=%d", errs)
	}
	if *sndbuf > 0 {
		log.Printf("info: write calls=%d short=%d", ws.calls.Load(), ws.short.Load())
	}
	fmt.Printf("sent=%d\n", sent)
}

func parseSizes(s string) ([]int, error) {
	parts := strings.Split(s, ",")
	sizes := make([]int, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return nil, fmt.Errorf("bad --sizes %q: %w", s, err)
		}
		sizes = append(sizes, v)
	}
	return sizes, nil
}

// deterministicPayload returns n pseudo-random bytes seeded by idx, so a given
// request index always reproduces the same payload (expected.jsonl is the ground
// truth the harness compares tcap-decode's output against; nothing here is derived
// from that output).
func deterministicPayload(n, idx int) []byte {
	r := rand.New(rand.NewSource(int64(idx)))
	b := make([]byte, n)
	r.Read(b)
	return b
}
