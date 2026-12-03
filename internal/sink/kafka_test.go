package sink_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
	"github.com/sumanthkumarc/traffic-capture/internal/validate"
)

const (
	kafkaTestTopic = "tcap-test"
	dummyUser      = "dummy"
	dummyPassword  = "dummy-not-a-secret"
)

// newKafkaCluster starts a one-broker in-process kfake cluster on 127.0.0.1 with the
// test topic seeded as a single partition (so offsets give the exact message count),
// closed when the test ends.
func newKafkaCluster(t *testing.T, opts ...kfake.Opt) *kfake.Cluster {
	t.Helper()
	c, err := kfake.NewCluster(append([]kfake.Opt{kfake.NumBrokers(1), kfake.SeedTopics(1, kafkaTestTopic)}, opts...)...)
	if err != nil {
		t.Fatalf("kfake: %v", err)
	}
	t.Cleanup(c.Close)
	for _, a := range c.ListenAddrs() {
		if !strings.HasPrefix(a, "127.0.0.1:") {
			t.Fatalf("kfake listens on %s, want 127.0.0.1 only", a)
		}
	}
	return c
}

func kafkaURL(c *kfake.Cluster, query string) string {
	raw := "kafka://" + strings.Join(c.ListenAddrs(), ",") + "/" + kafkaTestTopic
	if query != "" {
		raw += "?" + query
	}
	return raw
}

// testTLS makes a throwaway self-signed certificate for 127.0.0.1. It returns the
// broker's TLS config, the certificate written as a PEM file (the sink's ca=) and a
// pool holding it (for the test consumer).
func testTLS(t *testing.T) (*tls.Config, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tcap-test-broker"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	srv := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
	}
	return srv, caPath, pool
}

// newSASLCluster starts a TLS kfake cluster that requires SASL, with the dummy user
// as superuser for every mechanism. It returns the cluster and the ca= file path.
func newSASLCluster(t *testing.T) (*kfake.Cluster, string, *x509.CertPool) {
	t.Helper()
	srv, caPath, pool := testTLS(t)
	c := newKafkaCluster(t, kfake.TLS(srv), kfake.EnableSASL(),
		kfake.Superuser("PLAIN", dummyUser, dummyPassword),
		kfake.Superuser("SCRAM-SHA-256", dummyUser, dummyPassword),
		kfake.Superuser("SCRAM-SHA-512", dummyUser, dummyPassword))
	return c, caPath, pool
}

// openKafka parses raw and opens it through the registry, as the supervisor will.
func openKafka(t *testing.T, raw string) sink.Sink {
	t.Helper()
	u, err := sink.ParseOutput(raw, sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	if err != nil {
		t.Fatalf("OpenAll: %v", err)
	}
	return s
}

func closeWithin(t *testing.T, s sink.Sink, d time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	if err := s.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func sinkErrors(t *testing.T, s sink.Sink) int64 {
	t.Helper()
	st, ok := s.(sink.Statser)
	if !ok {
		t.Fatalf("kafka sink %T does not implement sink.Statser", s)
	}
	return st.Stats().Errors
}

// consumeKafka reads the test topic from the start until it has n messages, and
// checks they are exactly offsets 0..n-1 of the one partition.
func consumeKafka(t *testing.T, c *kfake.Cluster, n int, opts ...kgo.Opt) []*kgo.Record {
	t.Helper()
	cl, err := kgo.NewClient(append([]kgo.Opt{
		kgo.SeedBrokers(c.ListenAddrs()...),
		kgo.ConsumeTopics(kafkaTestTopic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
	}, opts...)...)
	if err != nil {
		t.Fatalf("consumer: %v", err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var recs []*kgo.Record
	for len(recs) < n {
		fs := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			t.Fatalf("consumed %d of %d messages before the deadline", len(recs), n)
		}
		fs.EachError(func(_ string, _ int32, err error) { t.Fatalf("fetch: %v", err) })
		recs = append(recs, fs.Records()...)
	}
	for i, r := range recs {
		if r.Partition != 0 || r.Offset != int64(i) {
			t.Fatalf("message %d at partition %d offset %d, want 0/%d", i, r.Partition, r.Offset, i)
		}
	}
	if len(recs) != n {
		t.Fatalf("consumed %d messages, want %d", len(recs), n)
	}
	return recs
}

func header(r *kgo.Record, key string) (string, bool) {
	for _, h := range r.Headers {
		if h.Key == key {
			return string(h.Value), true
		}
	}
	return "", false
}

// lockedBuffer is a goroutine-safe log destination.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLog sends the standard logger, which the kafka sink logs through, to a
// buffer for the rest of the test, keeping test output clean and inspectable.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

func kafkaRequest(i int, conn string) *record.Request {
	return &record.Request{
		Common: record.Common{
			ID:      [12]byte{0xab, byte(i >> 8), byte(i)},
			Started: time.Unix(1764547200, int64(i)),
			Source:  "tls",
			Proto:   "h2",
			Conn:    conn,
		},
		Method:    "POST",
		Path:      "/r" + strconv.Itoa(i),
		Authority: "svc:443",
		Headers:   []record.Header{{Name: "content-type", Value: "application/json"}},
		Body:      []byte(`{"i":` + strconv.Itoa(i) + `}`),
	}
}

// TestKafkaRawMessageIsGorHeaderPlusPayload: with format=gor, one message is exactly
// what gor's Kafka output wrote: the gor header line and the HTTP payload, with no
// payload separator.
func TestKafkaRawMessageIsGorHeaderPlusPayload(t *testing.T) {
	c := newKafkaCluster(t)
	s := openKafka(t, kafkaURL(c, "format=gor"))
	r := kafkaRequest(7, "conn-1")
	if err := s.Write(context.Background(), r); err != nil {
		t.Fatalf("Write: %v", err)
	}
	closeWithin(t, s, 10*time.Second)

	m := consumeKafka(t, c, 1)[0]
	if bytes.HasSuffix(m.Value, []byte(sink.GorPayloadSeparator)) {
		t.Fatal("message value ends with the gor payload separator")
	}
	// gor's PluginWrite: msg.Meta (header line, with its newline) + msg.Data (HTTP).
	want := fmt.Sprintf("1 ab0007000000000000000000 %d 0\n", r.Started.UnixNano()) +
		string(sink.AppendHTTP1(nil, r))
	if string(m.Value) != want {
		t.Fatalf("message value differs from gor's header line + payload (%d bytes, want %d)", len(m.Value), len(want))
	}
	recs, err := validate.ReadRecords(bytes.NewReader(append(m.Value, sink.GorPayloadSeparator...)))
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if len(recs) != 1 || recs[0].Type != '1' || recs[0].ID != "ab0007000000000000000000" ||
		recs[0].TsNs != r.Started.UnixNano() || string(recs[0].Payload) != string(sink.AppendHTTP1(nil, r)) {
		t.Fatalf("ReadRecords parsed %d records, not the one written", len(recs))
	}
	if n := sinkErrors(t, s); n != 0 {
		t.Fatalf("Errors = %d, want 0", n)
	}
}

// TestKafkaAnyRecordKindFlows: the driver reads records only through Meta() and
// Kind(), so a kind it has never heard of reaches Kafka through its encoder; an
// encoder's ErrUnsupportedRecord comes back from Write unchanged.
func TestKafkaAnyRecordKindFlows(t *testing.T) {
	c := newKafkaCluster(t)
	u, err := sink.ParseOutput(kafkaURL(c, ""), sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	enc := &kindEncoder{}
	s, err := sink.Kafka{}.Open(context.Background(), u, enc, sink.Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Write(context.Background(), &fakeKind{record.Common{Conn: "conn-7", Source: "plain"}}); err != nil {
		t.Fatalf("Write(fake): %v", err)
	}
	closeWithin(t, s, 10*time.Second)

	m := consumeKafka(t, c, 1)[0]
	if string(m.Key) != "conn-7" {
		t.Errorf("key = %q, want Meta().Conn", m.Key)
	}
	if string(m.Value) != "fake conn-7\n" {
		t.Errorf("value = %q, want the encoder's bytes", m.Value)
	}
	if v, _ := header(m, "tcap-kind"); v != "fake" {
		t.Errorf("tcap-kind = %q, want fake", v)
	}
	if v, _ := header(m, "tcap-format"); v != "kinds" {
		t.Errorf("tcap-format = %q, want the encoder's name", v)
	}

	// gor cannot encode the fake kind: Write returns the encoder's error itself.
	gs := openKafka(t, kafkaURL(c, "format=gor"))
	defer closeWithin(t, gs, 10*time.Second)
	fake := &fakeKind{record.Common{Conn: "c"}}
	_, encErr := sink.Gor{}.Encode(fake)
	err = gs.Write(context.Background(), fake)
	if !errors.Is(err, sink.ErrUnsupportedRecord) || err.Error() != encErr.Error() {
		t.Fatalf("Write(fake) with gor = %v, want the encoder's error %v unchanged", err, encErr)
	}
}

// TestKafkaKeyIsConnID: the message key is the record's connection key, so one
// connection's requests land, in order, in one partition.
func TestKafkaKeyIsConnID(t *testing.T) {
	c := newKafkaCluster(t)
	s := openKafka(t, kafkaURL(c, ""))
	conns := []string{"conn-a", "conn-b", "conn-a", "conn-c"}
	for i, conn := range conns {
		if err := s.Write(context.Background(), kafkaRequest(i, conn)); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	closeWithin(t, s, 10*time.Second)
	for i, m := range consumeKafka(t, c, len(conns)) {
		if string(m.Key) != conns[i] {
			t.Errorf("message %d key = %q, want %q", i, m.Key, conns[i])
		}
	}
}

// TestKafkaHeadersFormatAndSource: each message carries tcap-format, tcap-source and
// tcap-kind headers, and nothing else.
func TestKafkaHeadersFormatAndSource(t *testing.T) {
	c := newKafkaCluster(t)
	s := openKafka(t, kafkaURL(c, ""))
	tlsReq := kafkaRequest(1, "c1")
	plainReq := kafkaRequest(2, "c2")
	plainReq.Source = "plain"
	for _, r := range []*record.Request{tlsReq, plainReq} {
		if err := s.Write(context.Background(), r); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	closeWithin(t, s, 10*time.Second)
	for i, m := range consumeKafka(t, c, 2) {
		want := []string{"tcap-format=gor", "tcap-source=" + []string{"tls", "plain"}[i], "tcap-kind=http"}
		var got []string
		for _, h := range m.Headers {
			got = append(got, h.Key+"="+string(h.Value))
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("message %d headers %v, want %v", i, got, want)
		}
	}
}

// TestKafkaCloseFlushesWithinGrace: Close delivers everything Write accepted.
func TestKafkaCloseFlushesWithinGrace(t *testing.T) {
	c := newKafkaCluster(t)
	s := openKafka(t, kafkaURL(c, ""))
	const n = 1000
	for i := 0; i < n; i++ {
		if err := s.Write(context.Background(), kafkaRequest(i, "c"+strconv.Itoa(i%7))); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	closeWithin(t, s, 10*time.Second)
	if e := sinkErrors(t, s); e != 0 {
		t.Fatalf("Errors = %d, want 0", e)
	}
	consumeKafka(t, c, n)
	if err := s.Write(context.Background(), kafkaRequest(n, "c")); err == nil {
		t.Fatal("Write after Close succeeded")
	}
}

// TestKafkaCloseReportsUnflushed: with the brokers gone, Close gives up when its
// context ends and says how many records were not delivered.
func TestKafkaCloseReportsUnflushed(t *testing.T) {
	logs := captureLog(t)
	c := newKafkaCluster(t)
	s := openKafka(t, kafkaURL(c, ""))
	c.Close()
	for i := 0; i < 5; i++ {
		if err := s.Write(context.Background(), kafkaRequest(i, "c")); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := s.Close(ctx)
	if err == nil || !strings.Contains(err.Error(), "kafka: 5 records not flushed within grace") {
		t.Fatalf("Close = %v, want the unflushed count", err)
	}
	if e := sinkErrors(t, s); e != 5 {
		t.Errorf("Errors = %d, want the 5 records the closed client failed", e)
	}
	if strings.Count(logs.String(), "\n") != 1 || !strings.Contains(logs.String(), "sink kafka: delivery failed") {
		t.Errorf("want exactly one delivery-failure log line, got %q", logs.String())
	}
	if strings.Contains(logs.String(), "/r1") || strings.Contains(logs.String(), `{"i":`) {
		t.Errorf("log line carries record content: %q", logs.String())
	}
}

// TestKafkaWriteBackpressureNeverDrops: with max-buffered records awaiting a slow
// broker, Write blocks (here until its context ends, returning that error rather
// than dropping the record); once the broker answers, every accepted record arrives.
func TestKafkaWriteBackpressureNeverDrops(t *testing.T) {
	c := newKafkaCluster(t)
	release := make(chan struct{})
	stalled := make(chan struct{})
	var once, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock) // runs before the cluster's Close
	c.ControlKey(kmsg.Produce.Int16(), func(kmsg.Request) (kmsg.Response, error, bool) {
		once.Do(func() { close(stalled) })
		c.SleepControl(func() { <-release })
		return nil, nil, false // then let the cluster handle it normally
	})

	s := openKafka(t, kafkaURL(c, "max-buffered=10&linger=0"))
	for i := 0; i < 10; i++ {
		if err := s.Write(context.Background(), kafkaRequest(i, "c")); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	select {
	case <-stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("no produce request reached the broker")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err := s.Write(ctx, kafkaRequest(99, "c"))
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Write with 10 records unacknowledged = %v, want it to block until its context ends", err)
	}

	unblock()
	for i := 10; i < 20; i++ {
		if err := s.Write(context.Background(), kafkaRequest(i, "c")); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	closeWithin(t, s, 10*time.Second)
	if e := sinkErrors(t, s); e != 0 {
		t.Fatalf("Errors = %d, want 0", e)
	}
	for i, m := range consumeKafka(t, c, 20) {
		if want := "/r" + strconv.Itoa(i) + " "; !bytes.Contains(m.Value, []byte(want)) {
			t.Fatalf("message %d is not record %d", i, i)
		}
	}
}

// TestKafkaSASLFromEnvOnly: the SASL credentials are accepted only from their
// environment variables, reach the client (it authenticates, over TLS, with each
// mechanism), and never appear in the URL's printed forms, in an error or in a log
// line.
func TestKafkaSASLFromEnvOnly(t *testing.T) {
	logs := captureLog(t)
	for _, q := range []string{"sasl=plain&sasl-password=" + dummyPassword, "sasl=plain&sasl-user=" + dummyUser} {
		_, err := sink.ParseOutput("kafka://127.0.0.1:9092/t?tls=1&"+q, sink.Options{})
		if err == nil || !strings.Contains(err.Error(), "must come from TCAP_KAFKA_SASL_") {
			t.Fatalf("ParseOutput with a credential in the URL: error %v, want the env-only error", err)
		}
		if strings.Contains(err.Error(), dummyPassword) {
			t.Fatal("error echoes the password")
		}
	}
	_, err := sink.ParseOutput("kafka://127.0.0.1:9092/t?tls=1&sasl=scram-sha-256", sink.Options{})
	if err == nil || !strings.Contains(err.Error(), "TCAP_KAFKA_SASL_USER") || !strings.Contains(err.Error(), "TCAP_KAFKA_SASL_PASSWORD") {
		t.Fatalf("sasl without credentials: error %v, want it to name both env variables", err)
	}

	t.Setenv("TCAP_KAFKA_SASL_USER", dummyUser)
	t.Setenv("TCAP_KAFKA_SASL_PASSWORD", dummyPassword)
	c, caPath, pool := newSASLCluster(t)
	mechs := map[string]sasl.Mechanism{
		"plain":         plain.Auth{User: dummyUser, Pass: dummyPassword}.AsMechanism(),
		"scram-sha-256": scram.Auth{User: dummyUser, Pass: dummyPassword}.AsSha256Mechanism(),
		"scram-sha-512": scram.Auth{User: dummyUser, Pass: dummyPassword}.AsSha512Mechanism(),
	}
	written := 0
	for _, mech := range []string{"plain", "scram-sha-256", "scram-sha-512"} {
		raw := kafkaURL(c, "tls=1&ca="+caPath+"&sasl="+mech)
		u, err := sink.ParseOutput(raw, sink.Options{})
		if err != nil {
			t.Fatalf("%s: ParseOutput: %v", mech, err)
		}
		if u.Params["sasl-user"] != dummyUser || u.Params["sasl-password"] != dummyPassword {
			t.Fatalf("%s: the client config lacks the credential from the environment", mech)
		}
		for _, shown := range []string{u.Raw, u.String(), fmt.Sprint(u), fmt.Sprintf("%v %+v %s", u, u, u)} {
			if strings.Contains(shown, dummyPassword) {
				t.Fatalf("%s: a printed form of the OutputURL contains the password", mech)
			}
		}
		s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
		if err != nil {
			t.Fatalf("%s: OpenAll: %v", mech, err)
		}
		if err := s.Write(context.Background(), kafkaRequest(written, "c")); err != nil {
			t.Fatalf("%s: Write: %v", mech, err)
		}
		written++
		closeWithin(t, s, 10*time.Second)
		if e := sinkErrors(t, s); e != 0 {
			t.Fatalf("%s: Errors = %d: the sink did not authenticate", mech, e)
		}
		consumeKafka(t, c, written, kgo.DialTLSConfig(&tls.Config{RootCAs: pool}), kgo.SASL(mechs[mech]))
	}
	if strings.Contains(logs.String(), dummyPassword) {
		t.Fatal("the password appears in a log line")
	}
}

// TestKafkaSASLRequiresTLS: SASL credentials never travel in cleartext, so every
// sasl mechanism needs tls=1 (checked without I/O, at ParseOutput).
func TestKafkaSASLRequiresTLS(t *testing.T) {
	t.Setenv("TCAP_KAFKA_SASL_USER", dummyUser)
	t.Setenv("TCAP_KAFKA_SASL_PASSWORD", dummyPassword)
	const want = "sink kafka: sasl requires tls=1 (credentials would otherwise travel in cleartext)"
	for _, mech := range []string{"plain", "scram-sha-256", "scram-sha-512"} {
		for _, q := range []string{"sasl=" + mech, "sasl=" + mech + "&tls=0", "sasl=" + mech + "&tls=false"} {
			_, err := sink.ParseOutput("kafka://b1:9092/t?"+q, sink.Options{})
			if err == nil || err.Error() != want {
				t.Errorf("ParseOutput(%s): error %v, want %q", q, err, want)
			}
		}
		for _, q := range []string{"sasl=" + mech + "&tls=1&ca=/p/ca.pem", "sasl=" + mech + "&tls=1"} {
			if _, err := sink.ParseOutput("kafka://b1:9092/t?"+q, sink.Options{}); err != nil {
				t.Errorf("ParseOutput(%s): %v", q, err)
			}
		}
	}
}

// TestKafkaOpenFailsFastOnDeadBroker: a sink whose brokers cannot be reached fails at
// Open, before capture starts, within the open timeout: at once when the port
// refuses connections, and at the timeout when a listener never answers.
func TestKafkaOpenFailsFastOnDeadBroker(t *testing.T) {
	const timeout = 500 * time.Millisecond
	sink.SetKafkaOpenTimeout(t, timeout)

	refused, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedAddr := refused.Addr().String()
	refused.Close() // nothing listens there now

	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var held []net.Conn
	var heldMu sync.Mutex
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			heldMu.Lock()
			held = append(held, c) // accept, never answer
			heldMu.Unlock()
		}
	}()
	defer func() {
		heldMu.Lock()
		defer heldMu.Unlock()
		for _, c := range held {
			c.Close()
		}
	}()

	for _, addr := range []string{refusedAddr, silent.Addr().String()} {
		u, err := sink.ParseOutput("kafka://"+addr+"/"+kafkaTestTopic, sink.Options{})
		if err != nil {
			t.Fatalf("ParseOutput: %v", err)
		}
		start := time.Now()
		s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
		elapsed := time.Since(start)
		if err == nil {
			s.Close(context.Background())
			t.Fatalf("OpenAll(%s) succeeded with no broker", addr)
		}
		if !strings.HasPrefix(err.Error(), "sink kafka: brokers unreachable or authentication failed: ") {
			t.Errorf("OpenAll(%s) error %q", addr, err)
		}
		if elapsed > timeout+2*time.Second {
			t.Errorf("OpenAll(%s) took %v, want about the %v open timeout", addr, elapsed, timeout)
		}
	}
}

// TestKafkaOpenFailsOnWrongPassword: a wrong SASL password fails Open, and the error
// contains neither the right password nor the wrong one.
func TestKafkaOpenFailsOnWrongPassword(t *testing.T) {
	const wrongPassword = "dummy-wrong-password"
	logs := captureLog(t)
	c, caPath, _ := newSASLCluster(t)
	t.Setenv("TCAP_KAFKA_SASL_USER", dummyUser)
	t.Setenv("TCAP_KAFKA_SASL_PASSWORD", wrongPassword)
	for _, mech := range []string{"plain", "scram-sha-256", "scram-sha-512"} {
		u, err := sink.ParseOutput(kafkaURL(c, "tls=1&ca="+caPath+"&sasl="+mech), sink.Options{})
		if err != nil {
			t.Fatalf("%s: ParseOutput: %v", mech, err)
		}
		s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
		if err == nil {
			s.Close(context.Background())
			t.Fatalf("%s: OpenAll with a wrong password succeeded", mech)
		}
		if !strings.HasPrefix(err.Error(), "sink kafka: brokers unreachable or authentication failed: ") {
			t.Errorf("%s: OpenAll error %q", mech, err)
		}
		for _, secret := range []string{dummyPassword, wrongPassword} {
			if strings.Contains(err.Error(), secret) || strings.Contains(logs.String(), secret) {
				t.Fatalf("%s: a password appears in the Open error or a log line", mech)
			}
		}
	}
}

// metadataTopicRequests counts the Metadata requests the cluster receives that name
// topic (Ping's broker-only Metadata names none), without handling them.
func metadataTopicRequests(c *kfake.Cluster, topic string) func() int {
	var mu sync.Mutex
	n := 0
	c.ControlKey(kmsg.Metadata.Int16(), func(req kmsg.Request) (kmsg.Response, error, bool) {
		for _, rt := range req.(*kmsg.MetadataRequest).Topics {
			if rt.Topic != nil && *rt.Topic == topic {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}
		return nil, nil, false
	})
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// TestKafkaOpenFailsOnMissingTopic: a reachable cluster without the topic (and no
// auto-create) fails Open, naming the topic, instead of letting every record fail
// after capture starts.
func TestKafkaOpenFailsOnMissingTopic(t *testing.T) {
	c := newKafkaCluster(t) // seeds only kafkaTestTopic; auto-create is off
	const missing = "tcap-missing-topic"
	u, err := sink.ParseOutput("kafka://"+strings.Join(c.ListenAddrs(), ",")+"/"+missing, sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	start := time.Now()
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	if err == nil {
		s.Close(context.Background())
		t.Fatal("OpenAll succeeded for a topic the brokers do not have")
	}
	want := `sink kafka: topic "` + missing + `" not found on the brokers (create it first; auto-create is not relied on)`
	if err.Error() != want {
		t.Fatalf("OpenAll error %q, want %q", err, want)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("OpenAll took %v", elapsed)
	}
}

// TestKafkaOpenSucceedsWhenTopicExists: with the topic present, Open succeeds, and it
// did ask the brokers about that topic before returning.
func TestKafkaOpenSucceedsWhenTopicExists(t *testing.T) {
	c := newKafkaCluster(t)
	asked := metadataTopicRequests(c, kafkaTestTopic)
	s := openKafka(t, kafkaURL(c, ""))
	if n := asked(); n == 0 {
		t.Fatal("Open returned without a Metadata request naming the topic")
	}
	closeWithin(t, s, 10*time.Second)
}

// TestKafkaOpenReportsTopicError: any other per-topic metadata error fails Open with
// the topic and the error's name.
func TestKafkaOpenReportsTopicError(t *testing.T) {
	c := newKafkaCluster(t)
	c.ControlKey(kmsg.Metadata.Int16(), func(req kmsg.Request) (kmsg.Response, error, bool) {
		mreq := req.(*kmsg.MetadataRequest)
		if len(mreq.Topics) != 1 || mreq.Topics[0].Topic == nil || *mreq.Topics[0].Topic != kafkaTestTopic {
			return nil, nil, false // Ping's broker-only request: handle normally
		}
		c.KeepControl()
		resp := mreq.ResponseKind().(*kmsg.MetadataResponse)
		resp.Version = mreq.Version
		rt := kmsg.NewMetadataResponseTopic()
		rt.Topic = kmsg.StringPtr(kafkaTestTopic)
		rt.ErrorCode = kerr.TopicAuthorizationFailed.Code
		resp.Topics = append(resp.Topics, rt)
		return resp, nil, true
	})
	u, err := sink.ParseOutput(kafkaURL(c, ""), sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	if err == nil {
		s.Close(context.Background())
		t.Fatal("OpenAll succeeded although the topic's metadata carried an error")
	}
	if want := `sink kafka: topic "` + kafkaTestTopic + `": TOPIC_AUTHORIZATION_FAILED`; err.Error() != want {
		t.Fatalf("OpenAll error %q, want %q", err, want)
	}
}

// TestKafkaOpenTopicCheckIsBounded: a broker that answers Ping but never answers the
// topic's Metadata request still fails Open within the open timeout.
func TestKafkaOpenTopicCheckIsBounded(t *testing.T) {
	const timeout = 500 * time.Millisecond
	sink.SetKafkaOpenTimeout(t, timeout)
	c := newKafkaCluster(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) }) // runs before the cluster's Close
	c.ControlKey(kmsg.Metadata.Int16(), func(req kmsg.Request) (kmsg.Response, error, bool) {
		c.KeepControl()
		if len(req.(*kmsg.MetadataRequest).Topics) > 0 {
			c.SleepControl(func() { <-release })
		}
		return nil, nil, false
	})
	u, err := sink.ParseOutput(kafkaURL(c, ""), sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	start := time.Now()
	s, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	elapsed := time.Since(start)
	if err == nil {
		s.Close(context.Background())
		t.Fatal("OpenAll succeeded without a topic metadata answer")
	}
	if want := `sink kafka: topic "` + kafkaTestTopic + `": no metadata answer: context deadline exceeded`; err.Error() != want {
		t.Errorf("OpenAll error %q, want %q", err, want)
	}
	if elapsed > timeout+2*time.Second {
		t.Errorf("OpenAll took %v, want about the %v open timeout", elapsed, timeout)
	}
}

// TestKafkaRequiredTopic: the topic is the URL path and must be given.
func TestKafkaRequiredTopic(t *testing.T) {
	for _, raw := range []string{"kafka://b1:9092", "kafka://b1:9092/", "kafka://b1:9092,b2:9092/?acks=all"} {
		_, err := sink.ParseOutput(raw, sink.Options{})
		if err == nil || err.Error() != "sink kafka requires topic" {
			t.Errorf("ParseOutput(%q): error %v, want the required-topic error", raw, err)
		}
	}
	for _, raw := range []string{"kafka://b1:9092/a/b", "kafka://b1:9092/a%20b", "kafka://b1:9092/" + strings.Repeat("t", 250)} {
		_, err := sink.ParseOutput(raw, sink.Options{})
		if err == nil || !strings.HasPrefix(err.Error(), "sink kafka: topic must be") {
			t.Errorf("ParseOutput(%q): error %v, want the invalid-topic error", raw, err)
		}
	}
	u, err := sink.ParseOutput("kafka://b1:9092,b2:9093/my.topic_1-x", sink.Options{})
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if u.Scheme != "kafka" || strings.Join(u.Hosts, ",") != "b1:9092,b2:9093" || u.Format != "gor" {
		t.Errorf("parsed %+v", u)
	}
}

// TestKafkaRequiresHosts: at least one broker; the opaque form (no //) has none, and
// its error echoes neither the URL nor anything in it.
func TestKafkaRequiresHosts(t *testing.T) {
	const want = "sink kafka requires at least one broker host:port"
	for _, raw := range []string{"kafka:topic", "kafka:user:pw@b1:9092/topic", "kafka:///topic", "kafka://,/topic"} {
		_, err := sink.ParseOutput(raw, sink.Options{})
		if err == nil || err.Error() != want {
			t.Errorf("ParseOutput(%q): error %v, want %q", raw, err, want)
			continue
		}
		if strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), raw) {
			t.Errorf("ParseOutput(%q): error echoes the URL: %v", raw, err)
		}
	}
}

// TestKafkaEnumParams: acks, compression and sasl take only their listed values.
func TestKafkaEnumParams(t *testing.T) {
	t.Setenv("TCAP_KAFKA_SASL_USER", dummyUser)
	t.Setenv("TCAP_KAFKA_SASL_PASSWORD", dummyPassword)
	ok := map[string][]string{
		"acks":        {"local", "all"},
		"compression": {"none", "snappy", "gzip", "lz4", "zstd"},
		"sasl":        {"plain", "scram-sha-256", "scram-sha-512"},
	}
	for name, vals := range ok {
		for _, v := range vals {
			if _, err := sink.ParseOutput("kafka://b1:9092/t?tls=1&"+name+"="+v, sink.Options{}); err != nil {
				t.Errorf("%s=%s: %v", name, v, err)
			}
		}
		_, err := sink.ParseOutput("kafka://b1:9092/t?"+name+"=bogus", sink.Options{})
		if want := "sink kafka: " + name + " must be one of " + strings.Join(vals, ", "); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s=bogus: error %v, want %q", name, err, want)
		}
	}
	// Every non-enum option is checked too, and opening applies each enum value.
	for _, q := range []string{"max-buffered=0", "max-buffered=x", "linger=-1s", "linger=x", "batch-bytes=0", "batch-bytes=2GB", "tls=maybe"} {
		if _, err := sink.ParseOutput("kafka://b1:9092/t?"+q, sink.Options{}); err == nil {
			t.Errorf("ParseOutput(%s) accepted", q)
		}
	}
	c := newKafkaCluster(t)
	for _, q := range []string{"acks=local&compression=none", "acks=all&compression=zstd&linger=0&batch-bytes=64KB&max-buffered=5",
		"compression=gzip", "compression=lz4", "compression=snappy"} {
		s := openKafka(t, kafkaURL(c, q))
		if err := s.Write(context.Background(), kafkaRequest(1, "c")); err != nil {
			t.Fatalf("Write(%s): %v", q, err)
		}
		closeWithin(t, s, 10*time.Second)
		if e := sinkErrors(t, s); e != 0 {
			t.Fatalf("%s: Errors = %d", q, e)
		}
	}
}

// TestKafkaTLSParamsPaired: ca, cert and key need tls=1, and cert and key go together.
// File existence is Open's business, not ParseOutput's, and Open's errors name the
// parameter, not the path.
func TestKafkaTLSParamsPaired(t *testing.T) {
	bad := map[string]string{
		"ca=/p/ca.pem":                    "sink kafka: ca, cert and key need tls=1",
		"cert=/p/c.pem&key=/p/k.pem":      "sink kafka: ca, cert and key need tls=1",
		"tls=0&ca=/p/ca.pem":              "sink kafka: ca, cert and key need tls=1",
		"tls=1&cert=/p/c.pem":             "sink kafka: cert and key must be given together",
		"tls=1&key=/p/k.pem":              "sink kafka: cert and key must be given together",
		"tls=1&ca=/p/ca.pem&key=/p/k.pem": "sink kafka: cert and key must be given together",
	}
	for q, want := range bad {
		_, err := sink.ParseOutput("kafka://b1:9092/t?"+q, sink.Options{})
		if err == nil || err.Error() != want {
			t.Errorf("ParseOutput(%s): error %v, want %q", q, err, want)
		}
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing-ca.pem")
	for _, q := range []string{"tls=1", "tls=true&ca=" + missing, "tls=1&ca=" + missing + "&cert=" + missing + "&key=" + missing} {
		if _, err := sink.ParseOutput("kafka://b1:9092/t?"+q, sink.Options{}); err != nil {
			t.Errorf("ParseOutput(%s): %v", q, err)
		}
	}
	u, _ := sink.ParseOutput("kafka://b1:9092/t?tls=1&ca="+missing, sink.Options{})
	_, err := sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	if err == nil || !strings.HasPrefix(err.Error(), "sink kafka: ca:") || strings.Contains(err.Error(), dir) {
		t.Errorf("Open with a missing ca file: error %v, want one naming ca but not the path", err)
	}
	u, _ = sink.ParseOutput("kafka://b1:9092/t?tls=1&cert="+missing+"&key="+missing, sink.Options{})
	_, err = sink.OpenAll(context.Background(), []sink.OutputURL{u}, sink.Options{})
	if err == nil || !strings.HasPrefix(err.Error(), "sink kafka: cert:") || strings.Contains(err.Error(), dir) {
		t.Errorf("Open with a missing cert file: error %v, want one naming cert but not the path", err)
	}
}

// TestKafkaValidatorsNeverEchoValue: no parameter validator puts the value it
// rejects into its error (the registry wraps it verbatim, and Env values are secrets).
func TestKafkaValidatorsNeverEchoValue(t *testing.T) {
	const v = "s3cr3t-value"
	checked := 0
	for _, p := range (sink.Kafka{}).Params() {
		if p.Validate == nil {
			continue
		}
		checked++
		err := p.Validate(v)
		if err == nil {
			t.Errorf("%s: Validate(%q) accepted", p.Name, v)
			continue
		}
		if strings.Contains(err.Error(), v) {
			t.Errorf("%s: Validate error echoes the value: %v", p.Name, err)
		}
	}
	if checked == 0 {
		t.Fatal("no validators found")
	}
	// The URL checks, too, never echo what they reject.
	for _, raw := range []string{"kafka://b1:9092/" + v + "/x", "kafka://b1:9092/t?tls=1&cert=/" + v} {
		if _, err := sink.ParseOutput(raw, sink.Options{}); err == nil || strings.Contains(err.Error(), v) {
			t.Errorf("ParseOutput: error %v must exist and not echo the value", err)
		}
	}
}

func TestHelpTextListsKafkaParams(t *testing.T) {
	h := sink.HelpText(sink.Options{})
	for _, want := range []string{"kafka://host:port[,host:port...]/topic",
		"acks", "compression", "tls", "ca", "cert", "key", "sasl", "sasl-user", "sasl-password",
		"max-buffered", "linger", "batch-bytes",
		"(one of: local, all)", "(one of: none, snappy, gzip, lz4, zstd)", "(one of: plain, scram-sha-256, scram-sha-512)",
		"(from env TCAP_KAFKA_SASL_USER only)", "(from env TCAP_KAFKA_SASL_PASSWORD only)",
		"default all", "default snappy", "default 10000", "default 50ms", "default 1MB", "requires tls=1"} {
		if !strings.Contains(h, want) {
			t.Errorf("HelpText lacks %q:\n%s", want, h)
		}
	}
}
