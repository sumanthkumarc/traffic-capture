// Command server runs a hand-wired grpc-go Echo service (see ../echo.proto and
// ../internal/wire -- no protoc-gen-go-grpc involved) over either TLS (a self-signed
// certificate generated at startup) or h2c (grpc-go's own "insecure" transport,
// which *is* cleartext HTTP/2), for the test/grpc-e2e.sh harness.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/sumanthkumarc/traffic-capture/test/bench/grpc/internal/wire"
)

func init() {
	wire.RegisterCodec()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "listen address")
	mode := flag.String("mode", "tls", `"tls" (self-signed cert) or "h2c" (cleartext)`)
	certOut := flag.String("cert-out", "/tmp/bench-grpc-ca.pem", "write the self-signed certificate here (tls mode only)")
	flag.Parse()

	var srv *grpc.Server
	switch *mode {
	case "tls":
		cert := selfSigned()
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
		if err := os.WriteFile(*certOut, pemBytes, 0o644); err != nil {
			log.Fatal(err)
		}
		creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}})
		srv = grpc.NewServer(grpc.Creds(creds))
	case "h2c":
		srv = grpc.NewServer()
	default:
		log.Fatalf("--mode must be tls or h2c, got %q", *mode)
	}

	srv.RegisterService(&serviceDesc, struct{}{})

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s (mode=%s)", *addr, *mode)
	log.Fatal(srv.Serve(lis))
}

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bench.local"},
		DNSNames:     []string{"bench.local", "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serviceDesc and callHandler hand-wire "echobench.Echo/Call" (see ../echo.proto)
// without protoc-gen-go-grpc: this is exactly the dispatch table protoc would
// generate for a single unary method, written by hand. HandlerType is the empty
// interface so grpc.Server.RegisterService's reflect.Type.Implements check (which
// normally verifies the server struct implements a generated service interface)
// trivially passes for any ss, including the unused struct{}{} passed in main.
var serviceDesc = grpc.ServiceDesc{
	ServiceName: "echobench.Echo",
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "Call", Handler: callHandler},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "echo.proto",
}

func callHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(wire.EchoMsg)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return echoCall(ctx, in)
	}
	info := &grpc.UnaryServerInfo{Server: srv, FullMethod: "/echobench.Echo/Call"}
	handler := func(ctx context.Context, req any) (any, error) {
		return echoCall(ctx, req.(*wire.EchoMsg))
	}
	return interceptor(ctx, in, info, handler)
}

// echoCall is the RPC body: return exactly what was sent.
func echoCall(_ context.Context, in *wire.EchoMsg) (*wire.EchoMsg, error) {
	return in, nil
}
