package adapter_test

// A test-only protocol decoder, "echo", registered exactly the way a real one (Redis
// RESP, Postgres wire, ...) would be: from its own package's init(), with no change to
// HandleChunk, the sinks or the encoders. It proves the decoder seam.

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// echoRecord is the echo decoder's record kind: one line a client wrote.
type echoRecord struct {
	record.Common
	Line string
}

func (*echoRecord) Kind() string { return "echo" }

// echoDecoder: a connection whose first write starts with "ECHO " is echo; every
// write-direction Feed ending in '\n' emits the line held so far as one record.
type echoDecoder struct {
	name      string
	wantsRead bool
	sniff     bool // false: pin-only (Sniff always says no)
}

const echoPrefix = "ECHO "

func (d echoDecoder) Name() string    { return d.name }
func (d echoDecoder) WantsRead() bool { return d.wantsRead }

func (d echoDecoder) Sniff(first []byte) adapter.Sniff {
	switch {
	case !d.sniff:
		return adapter.SniffNo
	case bytes.HasPrefix(first, []byte(echoPrefix)):
		return adapter.SniffYes
	case len(first) > 0 && len(first) < len(echoPrefix) && bytes.HasPrefix([]byte(echoPrefix), first):
		return adapter.SniffMore
	}
	return adapter.SniffNo
}

func (d echoDecoder) NewConn(id string, emit func(record.Record) error, warn func(string)) adapter.ConnDecoder {
	c := &echoConn{id: id, emit: emit}
	echoMu.Lock()
	echoConns[d.name+"/"+id] = c
	echoMu.Unlock()
	return c
}

// echoConns are every echo connection created, by decoder name and connection id, so
// tests can inspect what the adapter called.
var (
	echoMu    sync.Mutex
	echoConns = map[string]*echoConn{}
)

func echoConnFor(t *testing.T, decoder, id string) *echoConn {
	t.Helper()
	echoMu.Lock()
	defer echoMu.Unlock()
	c := echoConns[decoder+"/"+id]
	if c == nil {
		t.Fatalf("no %s connection %q was created", decoder, id)
	}
	return c
}

func echoConnExists(decoder, id string) bool {
	echoMu.Lock()
	defer echoMu.Unlock()
	return echoConns[decoder+"/"+id] != nil
}

type echoConn struct {
	id      string
	emit    func(record.Record) error
	held    []byte
	tainted bool // after Resync: discard up to the next '\n' (a protocol boundary)
	st      adapter.DecoderStats

	feeds, readFeeds, resyncs, flushes int
}

func (c *echoConn) Feed(data []byte, dir adapter.Direction, truncated bool) error {
	if dir == adapter.DirRead {
		c.readFeeds++
		return nil
	}
	c.feeds++
	if c.tainted {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return nil
		}
		data, c.tainted = data[i+1:], false
	}
	if len(data) == 0 {
		return nil
	}
	if len(c.held) == 0 {
		c.st.Requests++
	}
	c.held = append(c.held, data...)
	if c.held[len(c.held)-1] != '\n' {
		return nil
	}
	line := string(c.held[:len(c.held)-1])
	c.held = nil
	if err := c.emit(&echoRecord{Common: record.Common{Started: time.Unix(1, 0), Proto: "echo", Conn: c.id}, Line: line}); err != nil {
		return err
	}
	c.st.Emitted++
	return nil
}

func (c *echoConn) Resync() {
	c.resyncs++
	if len(c.held) > 0 {
		c.st.Lost++
		c.held = nil
	}
	c.tainted = true
}

func (c *echoConn) Flush() error {
	c.flushes++
	if len(c.held) > 0 {
		c.st.Partial++ // never emitted: it may be incomplete
		c.held = nil
	}
	return nil
}

func (c *echoConn) Stats() adapter.DecoderStats { return c.st }

func init() {
	adapter.RegisterDecoder(echoDecoder{name: "echo", wantsRead: true, sniff: true})
	adapter.RegisterDecoder(echoDecoder{name: "echo-noread", wantsRead: false, sniff: false})
}

// memSink keeps every record it is given.
type memSink struct {
	mu   sync.Mutex
	recs []record.Record
}

func (m *memSink) Write(_ context.Context, r record.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = append(m.recs, r)
	return nil
}

func (m *memSink) Close(context.Context) error { return nil }

func (m *memSink) echoLines() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.recs {
		if e, ok := r.(*echoRecord); ok {
			out = append(out, e.Line)
		}
	}
	return out
}

// checkExtIdentity asserts the registered-decoder identity on a stats snapshot.
func checkExtIdentity(t *testing.T, st adapter.Stats) {
	t.Helper()
	if st.ExtEmitted+st.ExtPartial+st.ExtLost != st.ExtRequests {
		t.Errorf("ext identity: extEmitted %d + extPartial %d + extLost %d != extRequests %d",
			st.ExtEmitted, st.ExtPartial, st.ExtLost, st.ExtRequests)
	}
}

func TestRegisterDecoderRejectsReservedAndDuplicate(t *testing.T) {
	for _, name := range []string{"auto", "h1", "h2", "echo"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("RegisterDecoder(%q) did not panic", name)
				}
			}()
			adapter.RegisterDecoder(echoDecoder{name: name})
		}()
	}
	var names []string
	for _, d := range adapter.Decoders() {
		names = append(names, d.Name())
	}
	if strings.Join(names, ",") != "echo,echo-noread" {
		t.Errorf("Decoders() = %v, want [echo echo-noread] (sorted, nothing added by the rejected calls)", names)
	}
}

func TestEchoDecoderRegisteredWithoutCoreChanges(t *testing.T) {
	ms := &memSink{}
	a := adapter.NewWithSink(adapter.Config{}, ms)
	if err := a.HandleChunk(adapter.Chunk{Conn: "core-1", Data: []byte("ECHO hello\n")}); err != nil {
		t.Fatal(err)
	}
	if got := ms.echoLines(); len(got) != 1 || got[0] != "ECHO hello" {
		t.Fatalf("echo records = %q, want one %q", got, "ECHO hello")
	}
	r := ms.recs[0]
	if r.Kind() != "echo" || r.Meta().Conn != "core-1" || r.Meta().Source != "tls" || r.Meta().ID == ([12]byte{}) {
		t.Errorf("record kind %q conn %q source %q id %x: want echo, core-1, tls (filled by the adapter), a non-zero id",
			r.Kind(), r.Meta().Conn, r.Meta().Source, r.Meta().ID)
	}
	st := a.Stats()
	if st.ExtConns != 1 || st.Emitted != 0 {
		t.Errorf("ExtConns %d Emitted %d, want 1 and 0 (Emitted is HTTP-only)", st.ExtConns, st.Emitted)
	}
	if st.Requests != 0 || st.Partial != 0 || st.AuthorityMismatch != 0 || st.LostStreams != 0 || st.OutOfOrder != 0 ||
		st.ResyncDrops != 0 || st.Frames != 0 || st.AuthRedacted != 0 {
		t.Errorf("HTTP counters not all zero: %+v", st)
	}
	if st.ExtRequests != 1 || st.ExtEmitted != 1 {
		t.Errorf("extRequests %d extEmitted %d, want 1 and 1", st.ExtRequests, st.ExtEmitted)
	}
	checkExtIdentity(t, st)

	a.Finish() // shutdown drain flushes the decoder
	if c := echoConnFor(t, "echo", "core-1"); c.flushes != 1 {
		t.Errorf("Flush called %d times on Finish, want 1", c.flushes)
	}
}

// A registered decoder's record counts only in the ext counters, never in the HTTP
// Stats.Emitted, so the frozen HTTP identity holds alongside the ext one.
func TestExtRecordsDoNotCountInEmitted(t *testing.T) {
	ms := &memSink{}
	a := adapter.NewWithSink(adapter.Config{}, ms)
	if err := a.HandleChunk(adapter.Chunk{Conn: "noemit-1", Data: []byte("ECHO one\n")}); err != nil {
		t.Fatal(err)
	}
	if len(ms.echoLines()) != 1 {
		t.Fatalf("echo records = %q, want one", ms.echoLines())
	}
	st := a.Stats()
	if st.Emitted != 0 || st.ExtEmitted != 1 {
		t.Errorf("Emitted %d extEmitted %d, want 0 and 1", st.Emitted, st.ExtEmitted)
	}
	if http := st.Emitted + st.Partial + st.AuthorityMismatch + st.LostStreams + st.OutOfOrder; http != st.Requests {
		t.Errorf("HTTP identity: emitted+partial+authMismatch+lost+outOfOrder = %d, requests = %d", http, st.Requests)
	}
	checkExtIdentity(t, st)
}

func TestSniffMoreBuffersAcrossChunks(t *testing.T) {
	ms := &memSink{}
	a := adapter.NewWithSink(adapter.Config{}, ms)
	for _, d := range []string{"EC", "HO hi\n"} {
		if err := a.HandleChunk(adapter.Chunk{Conn: "more-1", Data: []byte(d)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := ms.echoLines(); len(got) != 1 || got[0] != "ECHO hi" {
		t.Fatalf("echo records = %q, want one %q", got, "ECHO hi")
	}
	if st := a.Stats(); st.ResyncDrops != 0 || st.ExtConns != 1 {
		t.Errorf("ResyncDrops %d ExtConns %d, want 0 and 1", st.ResyncDrops, st.ExtConns)
	}

	// Bytes that every decoder rejects are still today's drop.
	if err := a.HandleChunk(adapter.Chunk{Conn: "more-2", Data: []byte("zzzz")}); err != nil {
		t.Fatal(err)
	}
	if st := a.Stats(); st.ResyncDrops != 1 {
		t.Errorf("ResyncDrops %d after an undecidable chunk, want 1", st.ResyncDrops)
	}
}

func TestDecoderPinnedSkipsSniff(t *testing.T) {
	ms := &memSink{}
	a := adapter.NewWithSink(adapter.Config{Protocols: []string{"echo"}}, ms)
	req := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
	if err := a.HandleChunk(adapter.Chunk{Conn: "pin-1", Data: []byte(req)}); err != nil {
		t.Fatal(err)
	}
	if c := echoConnFor(t, "echo", "pin-1"); c.feeds != 1 {
		t.Errorf("echo Feed called %d times, want 1", c.feeds)
	}
	st := a.Stats()
	if st.Requests != 0 || st.ExtConns != 1 {
		t.Errorf("Requests %d ExtConns %d: want 0 (never parsed as HTTP/1.1) and 1", st.Requests, st.ExtConns)
	}
	if len(ms.recs) != 1 || ms.recs[0].Kind() != "echo" {
		t.Errorf("records = %v, want one echo record", ms.recs)
	}
}

func TestDecoderResyncOnGap(t *testing.T) {
	ms := &memSink{}
	a := adapter.NewWithSink(adapter.Config{}, ms)
	chunks := []adapter.Chunk{
		// write 100: Seg 0, then Seg 2 -- Seg 1 never arrived.
		{Conn: "gap-1", TS: 100, HasTS: true, Data: []byte("ECHO hel"), HasLastOfWrite: true, LastOfWrite: false, HasPrevTS: true, Seg: 0, HasSeg: true},
		{Conn: "gap-1", TS: 100, HasTS: true, Data: []byte("lo\n"), HasLastOfWrite: true, LastOfWrite: true, HasPrevTS: true, Seg: 2, HasSeg: true},
		// write 200, whole: decoded again after the protocol boundary.
		{Conn: "gap-1", TS: 200, HasTS: true, Data: []byte("ECHO next\n"), HasLastOfWrite: true, LastOfWrite: true, PrevTS: 100, HasPrevTS: true, Seg: 0, HasSeg: true},
	}
	for _, ch := range chunks {
		if err := a.HandleChunk(ch); err != nil {
			t.Fatal(err)
		}
	}
	c := echoConnFor(t, "echo", "gap-1")
	if c.resyncs != 1 {
		t.Errorf("Resync called %d times, want 1", c.resyncs)
	}
	if c.st.Lost != 1 {
		t.Errorf("echo Lost %d, want 1", c.st.Lost)
	}
	if got := ms.echoLines(); len(got) != 1 || got[0] != "ECHO next" {
		t.Errorf("echo records = %q, want only %q (the broken line is never emitted)", got, "ECHO next")
	}
	st := a.Stats()
	if st.ExtLost != 1 || st.ExtRequests != 2 || st.ExtEmitted != 1 {
		t.Errorf("extLost %d extRequests %d extEmitted %d, want 1, 2, 1", st.ExtLost, st.ExtRequests, st.ExtEmitted)
	}
	if st.LostStreams != 0 || st.OutOfOrder != 0 {
		t.Errorf("LostStreams %d OutOfOrder %d, want 0 (the decoder accounts for its own losses)", st.LostStreams, st.OutOfOrder)
	}
	checkExtIdentity(t, st)
}

func TestReadChunksOnlyWhenWanted(t *testing.T) {
	a := adapter.NewWithSink(adapter.Config{}, &memSink{})
	for _, ch := range []adapter.Chunk{
		{Conn: "read-1", Data: []byte("ECHO a\n")},
		{Conn: "read-1", Data: []byte("+OK\n"), Direction: adapter.DirRead},
	} {
		if err := a.HandleChunk(ch); err != nil {
			t.Fatal(err)
		}
	}
	if c := echoConnFor(t, "echo", "read-1"); c.readFeeds != 1 || c.feeds != 1 {
		t.Errorf("echo read Feeds %d write Feeds %d, want 1 and 1", c.readFeeds, c.feeds)
	}

	b := adapter.NewWithSink(adapter.Config{Protocols: []string{"echo-noread"}}, &memSink{})
	for _, ch := range []adapter.Chunk{
		{Conn: "read-2", Data: []byte("ECHO b\n")},
		{Conn: "read-2", Data: []byte("+OK\n"), Direction: adapter.DirRead},
	} {
		if err := b.HandleChunk(ch); err != nil {
			t.Fatal(err)
		}
	}
	if c := echoConnFor(t, "echo-noread", "read-2"); c.readFeeds != 0 || c.feeds != 1 {
		t.Errorf("echo-noread read Feeds %d write Feeds %d, want 0 and 1", c.readFeeds, c.feeds)
	}
	if st := b.Stats(); st.Events != 0 || st.ResyncDrops != 0 || st.Truncated != 0 {
		t.Errorf("an unwanted read chunk touched a stat: %+v", st)
	}
	// A read chunk on a connection no decoder owns yet never starts one.
	if err := b.HandleChunk(adapter.Chunk{Conn: "read-3", Data: []byte("ECHO c\n"), Direction: adapter.DirRead}); err != nil {
		t.Fatal(err)
	}
	if echoConnExists("echo-noread", "read-3") {
		t.Errorf("a read-direction first chunk started a decoder connection")
	}
}

func TestDecoderFlushOnIdleEviction(t *testing.T) {
	now := time.Unix(1000, 0)
	a := adapter.NewWithSink(adapter.Config{Now: func() time.Time { return now }}, &memSink{})
	if err := a.HandleChunk(adapter.Chunk{Conn: "idle-1", Data: []byte("ECHO part")}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Minute)
	if err := a.HandleLine([]byte(`{}`)); err != nil { // any line runs the idle sweep
		t.Fatal(err)
	}
	if c := echoConnFor(t, "echo", "idle-1"); c.flushes != 1 {
		t.Errorf("Flush called %d times on idle eviction, want 1", c.flushes)
	}
	st := a.Stats()
	if st.ExtPartial != 1 || st.ExtRequests != 1 || st.ExtEmitted != 0 {
		t.Errorf("extPartial %d extRequests %d extEmitted %d, want 1, 1, 0", st.ExtPartial, st.ExtRequests, st.ExtEmitted)
	}
	checkExtIdentity(t, st)
}

func TestExtRecordFlowsToJSONLAndGorRefuses(t *testing.T) {
	var buf bytes.Buffer
	a := adapter.NewWithSink(adapter.Config{}, sink.WriterSink(&buf, sink.JSONL{}))
	if err := a.HandleChunk(adapter.Chunk{Conn: "jsonl-1", Data: []byte("ECHO json\n")}); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	if !strings.Contains(line, `"kind":"echo"`) || !strings.Contains(line, `,"data":{`) || !strings.Contains(line, `"Line":"ECHO json"`) {
		t.Errorf("jsonl line lacks kind echo or data: %s", line)
	}

	// The gor encoder refuses the kind (what the adapter does with that refusal:
	// TestExtUnsupportedRecordCountedNotFatal).
	if _, err := (sink.Gor{}).Encode(&echoRecord{Line: "ECHO gor"}); !errors.Is(err, sink.ErrUnsupportedRecord) {
		t.Errorf("gor encoder: err = %v, want ErrUnsupportedRecord", err)
	}
}

// A decoder record the configured format cannot encode (gor) is dropped, counted in the
// ext Lost, warned about once per kind and format, and does not stop the adapter; HTTP
// records on the same adapter are unaffected.
func TestExtUnsupportedRecordCountedNotFatal(t *testing.T) {
	var buf bytes.Buffer
	var warns []string
	a := adapter.NewWithSink(adapter.Config{Warn: func(m string) { warns = append(warns, m) }}, sink.WriterSink(&buf, sink.Gor{}))
	for _, conn := range []string{"unsup-1", "unsup-2"} {
		if err := a.HandleChunk(adapter.Chunk{Conn: conn, Data: []byte("ECHO gor\n")}); err != nil {
			t.Fatalf("HandleChunk(%s) = %v, want nil (not fatal)", conn, err)
		}
	}
	st := a.Stats()
	if st.ExtLost != 2 || st.ExtEmitted != 0 || st.ExtRequests != 2 || st.Emitted != 0 {
		t.Errorf("extLost %d extEmitted %d extRequests %d Emitted %d, want 2, 0, 2, 0", st.ExtLost, st.ExtEmitted, st.ExtRequests, st.Emitted)
	}
	checkExtIdentity(t, st)
	var dropWarns []string
	for _, w := range warns {
		if strings.Contains(w, "cannot be encoded") {
			dropWarns = append(dropWarns, w)
		}
	}
	want := `records of kind "echo" cannot be encoded by the configured format and were dropped`
	if len(dropWarns) != 1 || dropWarns[0] != want {
		t.Errorf("drop warnings = %q, want exactly one %q", dropWarns, want)
	}
	if buf.Len() != 0 {
		t.Errorf("%d bytes written for refused records, want 0", buf.Len())
	}

	// The HTTP path on the same adapter still emits.
	if err := a.HandleChunk(adapter.Chunk{Conn: "unsup-http", Data: []byte("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n")}); err != nil {
		t.Fatal(err)
	}
	if st := a.Stats(); st.Emitted != 1 || st.Requests != 1 {
		t.Errorf("HTTP: Emitted %d Requests %d, want 1 and 1", st.Emitted, st.Requests)
	}
	if !strings.Contains(buf.String(), "GET /x HTTP/1.1") {
		t.Errorf("the HTTP request was not written in gor format")
	}
}
