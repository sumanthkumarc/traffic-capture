package adapter

// Tests for Config.Direction (read-direction capture for the plain source's eBPF
// engine, `ecapture tcp`) and for the Last rule on HTTP/1.1: the tcp module segments a
// write per iovec, so a non-final segment may be shorter than ecaptureMaxChunk, and the
// segment size no longer tells where a write ends.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
)

// withWriteSeq adds ecapture patch 0003's TS and patch 0004's Last, Seg and Prev
// fields to every event of a recorded (pre-0003) gotls fixture, the way the
// supervisor tests' fake ecapture does (internal/supervisor addFixtureTS): an event
// directly following a full-size chunk on the same connection is that write's next
// chunk, so an event is Last unless the next event on its connection continues it.
func withWriteSeq(t *testing.T, data []byte) []byte {
	t.Helper()
	type pending struct {
		m              map[string]any
		raw            []byte
		j              int
		ts, prev       uint64
		seg            int
		last, finished bool
	}
	ts := uint64(1000)
	lastLen := map[string]int{}
	lastTS := map[string]uint64{}
	prevWrite := map[string]uint64{}
	segOf := map[string]int{}
	open := map[string]*pending{}
	var lines []any // []byte (passed through) or *pending
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil || m["log_type"] != "LOG_TYPE_EVENT" {
			lines = append(lines, line)
			continue
		}
		text := m["event_payload"].(map[string]any)["text"].(map[string]any)
		raw, err := base64.StdEncoding.DecodeString(text["payload"].(string))
		if err != nil {
			t.Fatalf("payload: %v", err)
		}
		i := bytes.Index(raw, []byte("\nData:\n"))
		if i < 0 {
			t.Fatalf("unexpected preamble %q", raw[:min(len(raw), 120)])
		}
		j := bytes.LastIndex(raw[:i], []byte(", Len:"))
		if j < 0 {
			t.Fatalf("unexpected preamble %q", raw[:min(len(raw), 120)])
		}
		uuid := text["uuid"].(string)
		n := len(raw) - i - len("\nData:\n")
		continues := lastLen[uuid] == ecaptureMaxChunk
		ets := lastTS[uuid]
		if !continues {
			ts++
			ets = ts
		}
		if p := open[uuid]; p != nil {
			p.last, p.finished = !continues, true
		}
		if !continues {
			prevWrite[uuid], lastTS[uuid] = lastTS[uuid], ets
			segOf[uuid] = 0
		} else {
			segOf[uuid]++
		}
		lastLen[uuid] = n
		p := &pending{m: m, raw: raw, j: j, ts: ets, prev: prevWrite[uuid], seg: segOf[uuid]}
		lines = append(lines, p)
		open[uuid] = p
	}
	var out bytes.Buffer
	for _, l := range lines {
		switch v := l.(type) {
		case []byte:
			out.Write(v)
		case *pending:
			last := v.last || !v.finished
			l := 0
			if last {
				l = 1
			}
			field := fmt.Sprintf(", Last:%d, Seg:%d, Prev:%d, TS:%d", l, v.seg, v.prev, v.ts)
			withSeq := append(append(append([]byte{}, v.raw[:v.j]...), field...), v.raw[v.j:]...)
			v.m["event_payload"].(map[string]any)["text"].(map[string]any)["payload"] = base64.StdEncoding.EncodeToString(withSeq)
			b, err := json.Marshal(v.m)
			if err != nil {
				t.Fatal(err)
			}
			out.Write(b)
		}
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// statsOf runs jsonl through an Adapter with cfg and returns its final Stats.
func statsOf(t *testing.T, cfg Config, jsonl []byte) Stats {
	t.Helper()
	var out bytes.Buffer
	a := New(cfg, &out)
	if err := a.Run(bytes.NewReader(jsonl)); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return a.Stats()
}

// h1LastRequest is an HTTP/1.1 POST larger than 4096 bytes, so it can be split into a
// 4096-byte non-final segment and the rest (one writev of two iovecs, as the tcp
// module reports it).
func h1LastRequest(path string) []byte {
	body := `{"q":"` + string(bytes.Repeat([]byte("x"), 6000)) + `"}`
	return []byte(fmt.Sprintf("POST %s HTTP/1.1\r\nHost: bench.local:9443\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body))
}

// A non-final segment shorter than ecaptureMaxChunk (an iovec boundary) does not end
// its write: HTTP/1.1 takes the write boundary from Last, like HTTP/2.
func TestH1UsesLastWhenPresent(t *testing.T) {
	req := h1LastRequest("/one")
	seg0, seg1 := req[:4096], req[4096:]

	t.Run("in order", func(t *testing.T) {
		a, out := newTestAdapterOut(Config{RequireTS: true})
		if err := a.HandleLine(eventLine(t, "h1-last", 0, "write", tsLastPrevPreamble(100, 0, false, 0, seg0))); err != nil {
			t.Fatal(err)
		}
		if c := a.conns["h1-last"]; c == nil || c.ord.lastDone {
			t.Fatalf("after a Last:0 segment the write must still be open (ord.lastDone false)")
		}
		if err := a.HandleLine(eventLine(t, "h1-last", 0, "write", tsLastPrevPreamble(100, 0, true, 1, seg1))); err != nil {
			t.Fatal(err)
		}
		st := a.Stats()
		if st.Emitted != 1 || st.LostStreams != 0 || st.OutOfOrder != 0 || st.Partial != 0 {
			t.Fatalf("stats %+v, want Emitted=1 and nothing lost/out of order/partial", st)
		}
		recs := readRecords(t, out)
		if len(recs) != 1 || !bytes.Contains(recs[0].Payload, seg1[len(seg1)-64:]) {
			t.Fatalf("got %d records, want the whole request", len(recs))
		}
	})

	t.Run("another write between the segments", func(t *testing.T) {
		// The write's second segment is dispatched after the next write: the next write
		// is not the first one's continuation (Last said it was not over), so the first
		// request is dropped (out of order) and the second is emitted intact, instead of
		// being spliced into the first one's body.
		a, out := newTestAdapterOut(Config{RequireTS: true})
		next := []byte("GET /two HTTP/1.1\r\nHost: bench.local:9443\r\n\r\n")
		for _, line := range [][]byte{
			eventLine(t, "h1-last", 0, "write", tsLastPrevPreamble(100, 0, false, 0, seg0)),
			eventLine(t, "h1-last", 0, "write", tsLastPrevPreamble(200, 100, true, 0, next)),
			eventLine(t, "h1-last", 0, "write", tsLastPrevPreamble(100, 0, true, 1, seg1)),
		} {
			if err := a.HandleLine(line); err != nil {
				t.Fatal(err)
			}
		}
		a.Finish()
		st := a.Stats()
		recs := readRecords(t, out)
		if st.Emitted != 1 || len(recs) != 1 || !bytes.HasPrefix(recs[0].Payload, []byte("GET /two ")) {
			t.Fatalf("stats %+v, %d records: want only GET /two emitted", st, len(recs))
		}
		if st.OutOfOrder != 1 {
			t.Errorf("OutOfOrder = %d, want 1 (the cut POST)", st.OutOfOrder)
		}
		// Both requests sent are accounted for, each exactly once.
		if got := st.Emitted + st.Partial + st.AuthorityMismatch + st.LostStreams + st.OutOfOrder; got != 2 {
			t.Errorf("identity: %d accounted, want the 2 sent (%+v)", got, st)
		}
	})
}

// h1FixtureStats are the h1_start fixture's Stats on the tree before HTTP/1.1 took
// write boundaries from Last (recorded from that tree, not recomputed): raw is the
// fixture as recorded (no TS, so no Last either), seq with TS/Last/Seg/Prev added
// (withWriteSeq) as the supervisor tests feed it.
var h1FixtureStats = map[string]Stats{
	"raw": {Events: 421, DupFrames: 4, ResyncDrops: 9, Requests: 200, Emitted: 200, AuthRedacted: 200, Conns: 1},
	"seq": {Events: 421, DupFrames: 4, ResyncDrops: 9, Requests: 200, Emitted: 200, AuthRedacted: 200, Conns: 1},
}

// Every recorded gotls HTTP/1.1 fixture's Stats are unchanged by the Last rule.
func TestH1FixturesUnchangedWithLastRule(t *testing.T) {
	jsonl, _ := loadFixture(t, "h1_start")
	cfg := Config{DstPort: 9443, DstHost: "bench.local"}
	for variant, data := range map[string][]byte{"raw": jsonl, "seq": withWriteSeq(t, jsonl)} {
		if got, want := statsOf(t, cfg, data), h1FixtureStats[variant]; got != want {
			t.Errorf("h1_start %s:\n got  %+v\n want %+v", variant, got, want)
		}
	}
}

// Inbound capture: a server's socket reads (ecapture tcp --direction recv) are its
// clients' requests. With Direction "read" they are the request stream; the default
// ("write") takes none of them.
func TestAdapterAcceptsReadDirectionWhenConfigured(t *testing.T) {
	jsonl, meta := loadFixture(t, "tcp-recv-h2c")

	var out bytes.Buffer
	a := New(Config{Direction: "read", RequireTS: true, Source: "plain"}, &out)
	if err := a.Run(bytes.NewReader(jsonl)); err != nil {
		t.Fatalf("Run (read): %v", err)
	}
	st := a.Stats()
	if st.Emitted != int64(meta.Sent) {
		t.Errorf("read: Emitted = %d, want %d (meta.sent); stats %+v", st.Emitted, meta.Sent, st)
	}
	if got := st.Emitted + st.Partial + st.AuthorityMismatch + st.LostStreams + st.OutOfOrder; got != int64(meta.Sent) || st.UncountableTails != 0 {
		t.Errorf("read: identity %d (uncountableTails %d), want %d; stats %+v", got, st.UncountableTails, meta.Sent, st)
	}
	recs := readRecords(t, &out)
	if len(recs) != meta.Sent {
		t.Errorf("read: %d records written, want %d", len(recs), meta.Sent)
	}

	for _, dir := range []string{"", "write"} {
		var out bytes.Buffer
		a := New(Config{Direction: dir, RequireTS: true}, &out)
		if err := a.Run(bytes.NewReader(jsonl)); err != nil {
			t.Fatalf("Run (%q): %v", dir, err)
		}
		if st := a.Stats(); st.Emitted != 0 || st.Events != 0 || st.Conns != 0 || out.Len() != 0 {
			t.Errorf("Direction %q: the recv fixture must yield nothing; stats %+v, %d bytes out", dir, st, out.Len())
		}
	}
}

// fixtureStats are every recorded gotls fixture's Stats through the default Config
// (runFixture's): raw as recorded, seq with TS/Last/Seg/Prev added (withWriteSeq).
// Most rows were recorded from the tree before Config.Direction existed. The h2_start
// rows pin the current recording (re-recorded 2026-12-03 with 1KB bodies and the
// test-index-* bench paths) on the tree of that date, not an older tree.
var fixtureStats = map[string]Stats{
	"h1_start raw":       h1FixtureStats["raw"],
	"h1_start seq":       h1FixtureStats["seq"],
	"h2_start raw":       {Events: 488, Frames: 489, DupFrames: 7, Requests: 200, Emitted: 200, AuthRedacted: 200, Conns: 1},
	"h2_start seq":       {Events: 488, Frames: 469, DupFrames: 20, Requests: 200, Emitted: 200, AuthRedacted: 200, Conns: 1},
	"h2_large raw":       {Events: 592, Frames: 894, DupFrames: 2, Requests: 20, Emitted: 20, AuthRedacted: 20, Conns: 1},
	"h2_large seq":       {Events: 592, Frames: 206, DupFrames: 345, Requests: 20, Emitted: 20, AuthRedacted: 20, Conns: 1},
	"h2_mid_const raw":   {Events: 1211, Frames: 1607, DupFrames: 11, Requests: 396, Partial: 396, Conns: 1},
	"h2_mid_const seq":   {Events: 1211, Frames: 1584, DupFrames: 23, Requests: 396, Partial: 396, Conns: 1, Anchors: 1, HeldPeak: 5139},
	"h2_mid_varying raw": {Events: 1797, Frames: 2500, DupFrames: 9, Requests: 396, Partial: 396, Conns: 1},
	"h2_mid_varying seq": {Events: 1797, Frames: 1879, DupFrames: 324, Requests: 396, Partial: 396, Conns: 1, Anchors: 1, HeldPeak: 2067},
}

// The gotls (write-only) fixtures through the default Config, and with Direction
// "write" spelled out, give exactly the Stats they gave before Config.Direction.
func TestAdapterWriteDefaultUnchanged(t *testing.T) {
	for _, name := range []string{"h1_start", "h2_start", "h2_large", "h2_mid_const", "h2_mid_varying"} {
		jsonl, _ := loadFixture(t, name)
		for variant, data := range map[string][]byte{"raw": jsonl, "seq": withWriteSeq(t, jsonl)} {
			want := fixtureStats[name+" "+variant]
			for _, dir := range []string{"", "write"} {
				cfg := Config{DstPort: 9443, DstHost: "bench.local", Direction: dir}
				if got := statsOf(t, cfg, data); got != want {
					t.Errorf("%s %s Direction %q:\n got  %+v\n want %+v", name, variant, dir, got, want)
				}
			}
		}
	}
}

// fixtureUUIDs returns the distinct connection keys (event uuids) of a fixture.
func fixtureUUIDs(t *testing.T, jsonl []byte) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	for _, line := range bytes.Split(jsonl, []byte("\n")) {
		var ev ecaptureEvent
		if json.Unmarshal(line, &ev) == nil && ev.LogType == "LOG_TYPE_EVENT" {
			ids[ev.EventPayload.Text.UUID] = true
		}
	}
	return ids
}

// Direction "requests" (ecapture tcp --direction both with --local-port and --dst):
// the server-side reads on the local port and the client-side writes to the
// destination are two request streams on different connections, and both are parsed
// as requests, each connection on its own.
func TestAdapterRequestsModeParsesBothDirections(t *testing.T) {
	recv, recvMeta := loadFixture(t, "tcp-recv-h2c")
	send, sendMeta := loadFixture(t, "tcp-send-h2c")
	recvIDs, sendIDs := fixtureUUIDs(t, recv), fixtureUUIDs(t, send)
	for id := range recvIDs {
		if sendIDs[id] {
			t.Fatalf("fixtures share connection key %q", id)
		}
	}

	cs := &captureSink{}
	a := NewWithSink(Config{Direction: "requests", RequireTS: true, Source: "plain"}, cs)
	if err := a.Run(bytes.NewReader(append(append(append([]byte{}, recv...), '\n'), send...))); err != nil {
		t.Fatalf("Run: %v", err)
	}
	st := a.Stats()
	want := int64(recvMeta.Sent + sendMeta.Sent)
	if st.Emitted != want {
		t.Errorf("Emitted = %d, want %d (both fixtures' meta.sent); stats %+v", st.Emitted, want, st)
	}
	if got := st.Emitted + st.Partial + st.AuthorityMismatch + st.LostStreams + st.OutOfOrder; got != want || st.UncountableTails != 0 {
		t.Errorf("identity %d (uncountableTails %d), want %d; stats %+v", got, st.UncountableTails, want, st)
	}
	if st.Conns != int64(len(recvIDs)+len(sendIDs)) {
		t.Errorf("Conns = %d, want %d (each fixture connection on its own)", st.Conns, len(recvIDs)+len(sendIDs))
	}
	fromRecv, fromSend := 0, 0
	for _, r := range cs.reqs {
		switch {
		case recvIDs[r.Conn]:
			fromRecv++
		case sendIDs[r.Conn]:
			fromSend++
		default:
			t.Errorf("record on unknown connection %q", r.Conn)
		}
	}
	if fromRecv != recvMeta.Sent || fromSend != sendMeta.Sent {
		t.Errorf("records: %d on recv connections, %d on send connections; want %d and %d", fromRecv, fromSend, recvMeta.Sent, sendMeta.Sent)
	}
}
