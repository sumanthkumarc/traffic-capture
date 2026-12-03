package sink

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// Kafka produces records to a Kafka topic with franz-go:
//
//	kafka://h1:9092[,h2:9092...]/topic[?acks=all&compression=snappy&tls=1&ca=...&cert=...&key=...&sasl=scram-sha-256]
//
// Messages. One message per record: the key is the record's connection key
// (Meta().Conn), so a connection's requests stay ordered within one partition; the
// value is the encoder's output, except that for format=gor the trailing
// GorPayloadSeparator is dropped, so the value is the header line and HTTP payload
// exactly as goreplay's --output-kafka wrote them; the headers tcap-format,
// tcap-source and tcap-kind carry the encoder's name, Meta().Source and Kind().
//
// Delivery is asynchronous. Write hands the encoded bytes (never the record, whose
// slices alias the caller's buffers) to the client and returns; it blocks while
// max-buffered records await acknowledgement, and never drops one. Records accepted
// by Write are not aborted when Write's context ends later: only waiting for room is.
// A record whose delivery fails is counted in Stats().Errors, and the first failure
// is logged (with the standard logger) once, without any record content. Close
// flushes within its context's deadline and reports how many records it could not.
//
// Credentials. sasl-user and sasl-password come only from TCAP_KAFKA_SASL_USER and
// TCAP_KAFKA_SASL_PASSWORD, never from the URL, and sasl requires tls=1.
//
// Open fails, within kafkaOpenTimeout, unless a broker answers and has the topic, so
// unreachable brokers, bad credentials or a missing topic stop the capture before it
// starts (topic auto-creation is never relied on).
type Kafka struct{}

func init() { RegisterDriver(Kafka{}) }

const (
	kafkaScheme             = "kafka"
	defaultKafkaMaxBuffered = 10000
	defaultKafkaLinger      = 50 * time.Millisecond
	defaultKafkaBatchBytes  = 1 << 20
	minKafkaBatchBytes      = 512 // franz-go's ProducerBatchMaxBytes range
	maxKafkaBatchBytes      = 1 << 30
	maxKafkaTopicLen        = 249
	kafkaUserEnv            = "TCAP_KAFKA_SASL_USER"
	kafkaPasswordEnv        = "TCAP_KAFKA_SASL_PASSWORD"
	kafkaOpenTimeout        = 10 * time.Second // Open's broker connectivity check
)

// kafkaOpenWait bounds Open's connectivity check; tests shorten it.
var kafkaOpenWait = kafkaOpenTimeout

// Scheme implements Driver.
func (Kafka) Scheme() string { return kafkaScheme }

// Usage implements Usager.
func (Kafka) Usage() string { return "kafka://host:port[,host:port...]/topic[?param=value&...]" }

// Params implements Driver.
func (Kafka) Params() []ParamSpec {
	return []ParamSpec{
		{Name: "acks", Enum: []string{"local", "all"},
			Help: "all: every in-sync replica acknowledges (idempotent); local: the leader only (default all)"},
		{Name: "compression", Enum: []string{"none", "snappy", "gzip", "lz4", "zstd"},
			Help: "batch compression (default snappy)"},
		{Name: "tls", Validate: validateBool, Help: "1: connect with TLS (default 0)"},
		{Name: "ca", Help: "PEM CA bundle to verify the brokers with, instead of the system roots (needs tls=1)"},
		{Name: "cert", Help: "PEM client certificate (needs tls=1 and key)"},
		{Name: "key", Help: "PEM client private key (needs tls=1 and cert)"},
		{Name: "sasl", Enum: []string{"plain", "scram-sha-256", "scram-sha-512"},
			Help: "SASL mechanism (default none); requires tls=1, sasl-user and sasl-password"},
		{Name: "sasl-user", Env: kafkaUserEnv, Help: "SASL username"},
		{Name: "sasl-password", Env: kafkaPasswordEnv, Help: "SASL password"},
		{Name: "max-buffered", Validate: validatePositive,
			Help: "Write blocks while this many records await acknowledgement; none is dropped (default 10000)"},
		{Name: "linger", Validate: validateNonNegativeDuration,
			Help: "how long a partition waits for more records before sending a batch; 0 = none (default 50ms)"},
		{Name: "batch-bytes", Validate: validateKafkaBatchBytes,
			Help: "maximum batch size before compression; KB, MB or GB suffix; 512 to 1GB (default 1MB)"},
	}
}

var (
	errKafkaNoHosts   = errors.New("sink kafka requires at least one broker host:port")
	errKafkaNoTopic   = errors.New("sink kafka requires topic")
	errKafkaBadTopic  = fmt.Errorf("sink kafka: topic must be 1-%d characters from a-z A-Z 0-9 . _ -", maxKafkaTopicLen)
	errKafkaTLSParams = errors.New("sink kafka: ca, cert and key need tls=1")
	errKafkaCertPair  = errors.New("sink kafka: cert and key must be given together")
	errKafkaSASLTLS   = errors.New("sink kafka: sasl requires tls=1 (credentials would otherwise travel in cleartext)")
	errKafkaSASLCreds = fmt.Errorf("sink kafka: sasl requires sasl-user (set %s) and sasl-password (set %s)", kafkaUserEnv, kafkaPasswordEnv)
	errKafkaClosed    = errors.New("sink kafka: write after close")
)

// CheckURL implements URLChecker: brokers, a valid topic, TLS files only with tls=1
// (cert and key together), and, when sasl is set, tls=1 and credentials. It does no
// I/O; Open reads the TLS files.
func (Kafka) CheckURL(u OutputURL, _ Options) error {
	if len(u.Hosts) == 0 {
		return errKafkaNoHosts
	}
	topic := strings.TrimPrefix(u.Path, "/")
	if topic == "" {
		return errKafkaNoTopic
	}
	if !validKafkaTopic(topic) {
		return errKafkaBadTopic
	}
	p := u.Params
	tlsOn, _ := strconv.ParseBool(p["tls"]) // validated by its ParamSpec; absent is off
	_, ca := p["ca"]
	_, cert := p["cert"]
	_, key := p["key"]
	if !tlsOn && (ca || cert || key) {
		return errKafkaTLSParams
	}
	if cert != key {
		return errKafkaCertPair
	}
	if _, on := p["sasl"]; on {
		if !tlsOn {
			return errKafkaSASLTLS
		}
		if p["sasl-user"] == "" || p["sasl-password"] == "" {
			return errKafkaSASLCreds
		}
	}
	return nil
}

// validKafkaTopic reports whether t is a legal Kafka topic name.
func validKafkaTopic(t string) bool {
	if len(t) > maxKafkaTopicLen || t == "." || t == ".." {
		return false
	}
	for _, c := range t {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

var kafkaCodecs = map[string]kgo.CompressionCodec{
	"none":   kgo.NoCompression(),
	"snappy": kgo.SnappyCompression(),
	"gzip":   kgo.GzipCompression(),
	"lz4":    kgo.Lz4Compression(),
	"zstd":   kgo.ZstdCompression(),
}

// Open implements Driver. It reads the TLS files, builds the client and checks,
// within kafkaOpenTimeout of ctx, that a broker answers (over TLS and SASL, when
// set) and has the topic, so unreachable brokers, bad credentials or a missing topic
// fail before capture starts.
func (d Kafka) Open(ctx context.Context, u OutputURL, enc Encoder, opts Options) (Sink, error) {
	if err := d.CheckURL(u, opts); err != nil {
		return nil, err
	}
	p := u.Params
	maxBuffered := defaultKafkaMaxBuffered
	linger := defaultKafkaLinger
	batchBytes := int64(defaultKafkaBatchBytes)
	var err error
	if v, ok := p["max-buffered"]; ok {
		if maxBuffered, err = parsePositive(v); err != nil {
			return nil, fmt.Errorf("sink kafka: max-buffered: %w", err)
		}
	}
	if v, ok := p["linger"]; ok {
		if linger, err = parseNonNegativeDuration(v); err != nil {
			return nil, fmt.Errorf("sink kafka: linger: %w", err)
		}
	}
	if v, ok := p["batch-bytes"]; ok {
		if batchBytes, err = parseKafkaBatchBytes(v); err != nil {
			return nil, fmt.Errorf("sink kafka: batch-bytes: %w", err)
		}
	}
	compression := p["compression"]
	if compression == "" {
		compression = "snappy"
	}
	codec, ok := kafkaCodecs[compression]
	if !ok {
		return nil, errors.New("sink kafka: compression: unknown codec")
	}

	kopts := []kgo.Opt{
		kgo.SeedBrokers(u.Hosts...),
		kgo.DefaultProduceTopic(strings.TrimPrefix(u.Path, "/")),
		kgo.ProducerBatchCompression(codec),
		kgo.ProducerLinger(linger),
		kgo.ProducerBatchMaxBytes(int32(batchBytes)),
		// The sink's own slots bound what is outstanding at maxBuffered. A slot is
		// freed in the promise, just before franz-go uncounts the record, so franz-go
		// can briefly see one more; the +1 keeps its Produce from ever blocking.
		kgo.MaxBufferedRecords(maxBuffered + 1),
	}
	if p["acks"] == "local" {
		// Idempotent writes require acks from all in-sync replicas.
		kopts = append(kopts, kgo.RequiredAcks(kgo.LeaderAck()), kgo.DisableIdempotentWrite())
	} else {
		kopts = append(kopts, kgo.RequiredAcks(kgo.AllISRAcks()))
	}
	if on, _ := strconv.ParseBool(p["tls"]); on {
		tc, err := kafkaTLSConfig(p["ca"], p["cert"], p["key"])
		if err != nil {
			return nil, err
		}
		kopts = append(kopts, kgo.DialTLSConfig(tc))
	}
	if mech := kafkaSASL(p["sasl"], p["sasl-user"], p["sasl-password"]); mech != nil {
		kopts = append(kopts, kgo.SASL(mech))
	}

	secrets := []string{p["sasl-user"], p["sasl-password"]}
	cl, err := kgo.NewClient(kopts...)
	if err != nil {
		// franz-go's config errors name options, not their values; redact anyway.
		return nil, fmt.Errorf("sink kafka: %s", redact(err.Error(), secrets...))
	}
	pingErr, topicErr := checkKafka(ctx, cl, strings.TrimPrefix(u.Path, "/")) // closes cl on error
	switch {
	case pingErr != nil && p["sasl"] == "":
		return nil, fmt.Errorf("sink kafka: brokers unreachable or authentication failed: %w", pingErr)
	case pingErr != nil:
		// With SASL, franz-go's error can carry the broker's own error message, which
		// this sink does not control: keep only its text, with the credentials masked,
		// and do not wrap it.
		return nil, fmt.Errorf("sink kafka: brokers unreachable or authentication failed: %s", redact(pingErr.Error(), secrets...))
	case topicErr != nil:
		return nil, errors.New(redact(topicErr.Error(), secrets...))
	}
	return &kafkaSink{
		cl:      cl,
		enc:     enc,
		format:  []byte(enc.Name()),
		gor:     enc.Name() == defaultFormatName,
		slots:   make(chan struct{}, maxBuffered),
		closing: make(chan struct{}),
		secrets: secrets,
	}, nil
}

// checkKafka checks, within kafkaOpenWait of ctx, that a broker answers (Ping) and
// then that the brokers have the topic, and closes cl if either fails: pingErr
// reports the first, topicErr the second. franz-go's dial and connection handshake
// do not watch the context (they run to its own 10s dial timeout), so on expiry the
// client is closed, which ends them, and the result is the context's error.
func checkKafka(ctx context.Context, cl *kgo.Client, topic string) (pingErr, topicErr error) {
	ctx, cancel := context.WithTimeout(ctx, kafkaOpenWait)
	defer cancel()
	type result struct{ ping, topic error }
	var pinged atomic.Bool
	done := make(chan result, 1)
	go func() {
		if err := cl.Ping(ctx); err != nil {
			done <- result{ping: err}
			return
		}
		pinged.Store(true)
		done <- result{topic: checkKafkaTopic(ctx, cl, topic)}
	}()
	select {
	case r := <-done:
		if r.ping != nil || r.topic != nil {
			cl.Close()
		}
		return r.ping, r.topic
	case <-ctx.Done():
		cl.Close()
		<-done
		if pinged.Load() {
			return nil, fmt.Errorf("sink kafka: topic %q: no metadata answer: %w", topic, ctx.Err())
		}
		return ctx.Err(), nil
	}
}

// checkKafkaTopic asks the brokers for topic's metadata, without auto-creating it.
func checkKafkaTopic(ctx context.Context, cl *kgo.Client, topic string) error {
	req := kmsg.NewPtrMetadataRequest()
	rt := kmsg.NewMetadataRequestTopic()
	rt.Topic = kmsg.StringPtr(topic)
	req.Topics = []kmsg.MetadataRequestTopic{rt}
	req.AllowAutoTopicCreation = false
	resp, err := req.RequestWith(ctx, cl)
	if err != nil {
		return fmt.Errorf("sink kafka: topic %q: metadata request failed: %w", topic, err)
	}
	for _, t := range resp.Topics {
		if t.Topic == nil || *t.Topic != topic {
			continue
		}
		err := kerr.ErrorForCode(t.ErrorCode)
		if err == nil {
			return nil
		}
		if errors.Is(err, kerr.UnknownTopicOrPartition) {
			break
		}
		name := err.Error()
		var ke *kerr.Error
		if errors.As(err, &ke) {
			name = ke.Message
		}
		return fmt.Errorf("sink kafka: topic %q: %s", topic, name)
	}
	return fmt.Errorf("sink kafka: topic %q not found on the brokers (create it first; auto-create is not relied on)", topic)
}

// kafkaTLSConfig builds the client TLS config: the system roots or the ca bundle,
// and the client certificate if given. Errors name the parameter, never the path.
func kafkaTLSConfig(caPath, certPath, keyPath string) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		pem, err := readParamFile("ca", caPath)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("sink kafka: ca: no PEM certificate found")
		}
		tc.RootCAs = pool
	}
	if certPath != "" {
		certPEM, err := readParamFile("cert", certPath)
		if err != nil {
			return nil, err
		}
		keyPEM, err := readParamFile("key", keyPath)
		if err != nil {
			return nil, err
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("sink kafka: cert/key: %w", err)
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	return tc, nil
}

// readParamFile reads the file a parameter names. Its error names the parameter and
// the cause, without the path.
func readParamFile(param, path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, fmt.Errorf("sink kafka: %s: cannot read the file: %w", param, err)
	}
	return b, nil
}

func kafkaSASL(mech, user, pass string) sasl.Mechanism {
	switch mech {
	case "plain":
		return plain.Auth{User: user, Pass: pass}.AsMechanism()
	case "scram-sha-256":
		return scram.Auth{User: user, Pass: pass}.AsSha256Mechanism()
	case "scram-sha-512":
		return scram.Auth{User: user, Pass: pass}.AsSha512Mechanism()
	}
	return nil
}

// redact replaces each non-empty secret in s, longest first, so a secret that
// contains another (a password starting with the username) is replaced whole.
func redact(s string, secrets ...string) string {
	secrets = slices.Clone(secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, v := range secrets {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return s
}

// kafkaSink is the Kafka driver's Sink. Write is safe for concurrent use.
type kafkaSink struct {
	cl      *kgo.Client
	enc     Encoder
	format  []byte         // tcap-format header value, shared by every message (never modified)
	gor     bool           // strip the gor payload separator
	slots   chan struct{}  // one per record awaiting its promise: max-buffered
	closing chan struct{}  // closed by Close
	writing sync.RWMutex   // read-held by Write while it hands a record over; Close waits it out
	secrets []string       // redacted from logged errors
	pending sync.WaitGroup // records handed to the client whose promise has not run

	errs      atomic.Int64
	closeOnce sync.Once
	closeErr  error
}

// Write implements Sink. Only the encoder's output reaches the client; the key and
// header values are copies.
func (s *kafkaSink) Write(ctx context.Context, r record.Record) error {
	b, err := s.enc.Encode(r)
	if err != nil {
		return err
	}
	if s.gor {
		b = bytes.TrimSuffix(b, []byte(GorPayloadSeparator))
	}
	m := r.Meta()
	var key []byte // none: franz-go spreads keyless records over the partitions
	if m.Conn != "" {
		key = []byte(m.Conn)
	}
	rec := &kgo.Record{
		Key:   key,
		Value: b,
		Headers: []kgo.RecordHeader{
			{Key: "tcap-format", Value: s.format},
			{Key: "tcap-source", Value: []byte(m.Source)},
			{Key: "tcap-kind", Value: []byte(r.Kind())},
		},
	}
	s.writing.RLock()
	defer s.writing.RUnlock()
	select {
	case <-s.closing:
		return errKafkaClosed
	default:
	}
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("sink kafka: %w", ctx.Err())
	case <-s.closing:
		return errKafkaClosed
	}
	// Not ctx: franz-go fails a buffered record whose produce context ends, and a
	// record Write has accepted must be delivered or counted, not abandoned.
	s.pending.Add(1)
	s.cl.Produce(context.Background(), rec, s.delivered)
	return nil
}

// delivered is every record's promise. franz-go calls promises serially, once per
// record; it must not block (each record holds a slot, so the receive never does).
func (s *kafkaSink) delivered(_ *kgo.Record, err error) {
	defer s.pending.Done()
	<-s.slots
	if err != nil && s.errs.Add(1) == 1 {
		log.Printf("sink kafka: delivery failed (logged once; later failures are only counted): %s",
			redact(err.Error(), s.secrets...))
	}
}

// Stats implements Statser.
func (s *kafkaSink) Stats() SinkStats { return SinkStats{Errors: s.errs.Load()} }

// Close implements Sink: it flushes until ctx ends, then closes the client, which
// fails (and counts) whatever was not delivered. It returns once every record's
// promise has run, so Stats is final.
func (s *kafkaSink) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		close(s.closing) // wakes any Write waiting for a slot,
		s.writing.Lock() // then waits for Writes still handing a record over
		s.writing.Unlock()
		flushErr := s.cl.Flush(ctx)
		unflushed := s.cl.BufferedProduceRecords()
		s.cl.Close()
		s.pending.Wait() // franz-go calls every promise, failing the rest on Close
		if flushErr != nil && unflushed > 0 {
			s.closeErr = fmt.Errorf("sink kafka: %d records not flushed within grace", unflushed)
		}
	})
	return s.closeErr
}

var (
	errPositive         = errors.New("must be a positive integer")
	errNonNegDuration   = errors.New("must be a non-negative duration such as 50ms")
	errKafkaBatchBytesV = errors.New("must be a byte count from 512 to 1GB, with an optional KB, MB or GB suffix")
)

func validatePositive(v string) error { _, err := parsePositive(v); return err }

func validateNonNegativeDuration(v string) error { _, err := parseNonNegativeDuration(v); return err }

func validateKafkaBatchBytes(v string) error { _, err := parseKafkaBatchBytes(v); return err }

func parsePositive(v string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, errPositive
	}
	return n, nil
}

func parseNonNegativeDuration(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, errNonNegDuration
	}
	return d, nil
}

func parseKafkaBatchBytes(v string) (int64, error) {
	n, err := parseSize(v)
	if err != nil || n < minKafkaBatchBytes || n > maxKafkaBatchBytes {
		return 0, errKafkaBatchBytesV
	}
	return n, nil
}
