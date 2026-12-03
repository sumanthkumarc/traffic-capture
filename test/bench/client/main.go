// Rate-controlled HTTPS (HTTP/2) client mimicking search-engine query traffic (e.g.
// OpenSearch/Elasticsearch _search) for overhead benchmarks: Go DefaultTransport
// semantics, constant per-index paths, representative body sizes.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Request body sizes in KB, a representative query-size distribution (p50 ~5KB, p99 ~48KB).
var defaultSizesKB = []int{2, 3, 4, 5, 5, 5, 5, 6, 8, 10, 12, 16, 20, 48}

// Default candidate paths: generic placeholder search-index endpoints.
var defaultPaths = []string{"/test-index-1/_search?timeout=1000ms", "/test-index-2/_search?timeout=1000ms", "/test-index-3/_search?timeout=1000ms"}

// Single constant path and body size used by -const.
const (
	constPath   = "/test-index-1/_search?timeout=1000ms"
	constSizeKB = 5
)

// Authorization header sent by -auth. Dummy credentials only; never a real secret.
const dummyAuthHeader = "Basic ZHVtbXk6ZHVtbXk="

const hexDigits = "0123456789abcdef"

// randomHexBody returns n deterministic pseudo-random lowercase hex characters, seeded by
// idx so a given body index always reproduces the same bytes across recordings. Drawing one
// digit at a time from a single advancing rand.Rand (rather than, say, repeating a short
// random block) means no fixed-stride window of the output repeats: unlike the single
// repeated byte this replaces, two 16KB slices of the body are never byte-identical, so the
// adapter's frame/event dedup (which only drops exact duplicates) can't mistake a legitimate
// chunk for a retransmission.
func randomHexBody(n int, idx int) string {
	r := rand.New(rand.NewSource(int64(idx)))
	b := make([]byte, n)
	for i := range b {
		b[i] = hexDigits[r.Intn(len(hexDigits))]
	}
	return string(b)
}

func main() {
	host := flag.String("host", "https://127.0.0.1:9443", "server base URL")
	rate := flag.Int("rate", 25, "requests per second")
	dur := flag.Duration("duration", 30*time.Second, "how long to run")
	caFiles := flag.String("ca", "/tmp/bench-ca.pem", "comma-separated certificates of the local bench servers to trust (optional when -host is http://)")
	other := flag.String("other", "", "second server receiving non-target TLS traffic (e.g. https://127.0.0.1:9444)")
	otherRatio := flag.Int("other-ratio", 2, "non-target requests sent per target request")
	http1 := flag.Bool("http1", false, "disable HTTP/2 and force HTTP/1.1")
	auth := flag.Bool("auth", false, "send Authorization: "+dummyAuthHeader)
	constReq := flag.Bool("const", false, "use a single constant path and body size (5KB) instead of the varying defaults")
	bodyKB := flag.Int("body-kb", 0, "if > 0, use this fixed body size (KB) for every request instead of the varying default sizes")
	delay := flag.Duration("delay", 0, "sleep this long before the first request, so a capture can attach to the already-running process before its first connection")
	flag.Parse()

	isHTTPS := strings.HasPrefix(*host, "https://")

	tr := http.DefaultTransport.(*http.Transport).Clone()
	if isHTTPS {
		pool := x509.NewCertPool()
		for _, f := range strings.Split(*caFiles, ",") {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			caPEM, err := os.ReadFile(f)
			if err != nil {
				log.Fatal(err)
			}
			if !pool.AppendCertsFromPEM(caPEM) {
				log.Fatalf("no certificate in %s", f)
			}
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "bench.local"}
	}
	if *http1 {
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	paths := defaultPaths
	sizesKB := defaultSizesKB
	if *constReq {
		paths = []string{constPath}
		sizesKB = []int{constSizeKB}
	}
	if *bodyKB > 0 {
		sizesKB = []int{*bodyKB}
	}

	bodies := make([]string, len(sizesKB))
	for i, kb := range sizesKB {
		bodies[i] = fmt.Sprintf(`{"size":10,"query":{"terms":{"t":["%s"]}}}`, randomHexBody(kb*1024-48, i))
	}

	post := func(base string) error {
		req, err := http.NewRequest(http.MethodPost, base+paths[rand.Intn(len(paths))], strings.NewReader(bodies[rand.Intn(len(bodies))]))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if *auth {
			req.Header.Set("Authorization", dummyAuthHeader)
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil
	}

	if *delay > 0 {
		time.Sleep(*delay)
	}

	var mu sync.Mutex
	var lat []time.Duration
	var errs, inflight int64
	tick := time.NewTicker(time.Second / time.Duration(*rate))
	end := time.Now().Add(*dur)
	var wg sync.WaitGroup
	for time.Now().Before(end) {
		<-tick.C
		if atomic.LoadInt64(&inflight) > 512 {
			atomic.AddInt64(&errs, 1)
			continue
		}
		wg.Add(1)
		atomic.AddInt64(&inflight, 1)
		go func() {
			defer wg.Done()
			defer atomic.AddInt64(&inflight, -1)
			start := time.Now()
			err := post(*host)
			if *other != "" { // background traffic to another backend, not counted
				for i := 0; i < *otherRatio; i++ {
					post(*other)
				}
			}
			mu.Lock()
			if err != nil {
				errs++
			} else {
				lat = append(lat, time.Since(start))
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	if len(lat) == 0 {
		log.Fatalf("no successful requests, errs=%d", errs)
	}
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu := time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	log.Printf("RESULT n=%d errs=%d p50=%v p99=%v cpu=%.2fs cpu_per_req=%.1fus", len(lat), errs, lat[len(lat)/2], lat[len(lat)*99/100], cpu.Seconds(), float64(cpu.Microseconds())/float64(len(lat)))
}
