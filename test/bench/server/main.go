// Fake OpenSearch-ish HTTPS (HTTP/2) server for local capture overhead benchmarks.
// Responds to any POST with a JSON body of roughly -resp-ratio times the request size.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9443", "listen address")
	ratio := flag.Float64("resp-ratio", 1.6, "response size as a multiple of request size")
	certOut := flag.String("cert-out", "/tmp/bench-ca.pem", "write the self-signed certificate here for the client to trust")
	plain := flag.Bool("plain", false, "serve plain HTTP/1.1 on -addr, with no TLS and no cert file")
	flag.Parse()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		size := int(float64(n) * *ratio)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"took":1,"hits":{"hits":[{"_source":{"pad":"`+strings.Repeat("r", max(size-48, 1))+`"}}]}}`)
	})

	if *plain {
		log.Printf("listening on %s (plain http/1.1, no tls)", *addr)
		log.Fatal(http.ListenAndServe(*addr, handler))
		return
	}

	cert := selfSigned()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := os.WriteFile(*certOut, pemBytes, 0o644); err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:      *addr,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
		Handler:   handler,
	}
	log.Printf("listening on %s", *addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bench.local"},
		DNSNames:     []string{"bench.local", "bench-other.local", "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
