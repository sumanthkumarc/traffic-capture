package adapter

// Exhaustive dispatch-order check of the write-boundary state
// machine -- align.go's staged-anchor rule for events with Last/Seg/Prev
// (each scenario now ends with two whole requests fed after the permuted events, see
// permBuilder.finals).
// Under CPU pressure ecapture can dispatch a connection's writes in any order, but the
// chunks of one write never swap with each other (one BPF invocation emits them back to
// back into one per-CPU perf ring, which the reader drains in order, and --perf-reorder
// sorts stably by TS, equal for all of them). For every dispatch order -- even ones that
// swap a write's chunks -- nothing emitted may differ from what the client sent or be
// emitted twice; for every order that keeps each write's chunks in order (the ones
// that can happen), every request must also be counted exactly once.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"testing"
)

type permEvent struct {
	write int // index of the hooked write it is a chunk of
	line  []byte
	chunk Chunk // line, parsed the way handleEvent does (fed through HandleChunk: faster)
}

// lineChunk parses an ecapture event line into the Chunk handleEvent would build.
func lineChunk(t *testing.T, line []byte) Chunk {
	t.Helper()
	var ev ecaptureEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(ev.EventPayload.Text.Payload)
	if err != nil {
		t.Fatal(err)
	}
	ts, hasTS := preambleTS(raw)
	last, hasLast := preambleLast(raw)
	prev, hasPrev := preamblePrev(raw)
	seg, hasSeg := preambleSeg(raw)
	data, _, truncated := splitPreamble(raw)
	return Chunk{Conn: ev.EventPayload.Text.UUID, TS: ts, HasTS: hasTS, Data: data, Truncated: truncated,
		LastOfWrite: last, HasLastOfWrite: hasLast, PrevTS: prev, HasPrevTS: hasPrev, Seg: seg, HasSeg: hasSeg}
}

type permScenario struct {
	name   string
	pre    [][]byte // fed first: preface and a request that anchors the stream ids
	events []permEvent
	post   []Chunk           // fed last, in order: two whole requests (see finals)
	want   map[string][]byte // path -> body the client sent
}

// permuteFeasible calls f with every order of ev that keeps each write's chunks in
// their own order (the orders ecapture can dispatch).
func permuteFeasible(ev []permEvent, f func([]int)) {
	n := len(ev)
	used := make([]bool, n)
	order := make([]int, 0, n)
	var rec func()
	rec = func() {
		if len(order) == n {
			f(order)
			return
		}
		for i := 0; i < n; i++ {
			if used[i] || (i > 0 && ev[i-1].write == ev[i].write && !used[i-1]) {
				continue
			}
			used[i] = true
			order = append(order, i)
			rec()
			order = order[:len(order)-1]
			used[i] = false
		}
	}
	rec()
}

func permute(n int, f func([]int)) {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	var rec func(k int)
	rec = func(k int) {
		if k == n {
			f(p)
			return
		}
		for i := k; i < n; i++ {
			p[k], p[i] = p[i], p[k]
			rec(k + 1)
			p[k], p[i] = p[i], p[k]
		}
	}
	rec(0)
}

// permBuilder assembles one scenario's writes in TS order.
type permBuilder struct {
	t      *testing.T
	sim    *ecapSim
	enc    *testHPACKEncoder
	events []permEvent
	writes int
}

func (b *permBuilder) write(ts uint64, w []byte) {
	for _, l := range b.sim.write(b.t, ts, w) {
		b.events = append(b.events, permEvent{b.writes, l, lineChunk(b.t, l)})
	}
	b.writes++
}

// bodyGen returns a deterministic body of n bytes for a scenario's request number k.
type bodyGen func(n int, k byte) []byte

// binaryBody returns pseudo-random bytes; lowHeavy biases them to 0x00-0x09, the bytes
// that make a misaligned read look like a plausible frame header (a known frame type,
// a small length).
func binaryBody(seed int64, lowHeavy bool) bodyGen {
	return func(n int, k byte) []byte {
		r := rand.New(rand.NewSource(seed*1000 + int64(k)))
		b := make([]byte, n)
		for i := range b {
			if lowHeavy && r.Intn(4) != 0 {
				b[i] = byte(r.Intn(10))
			} else {
				b[i] = byte(r.Intn(256))
			}
		}
		return b
	}
}

// framesBody returns a body made of valid-looking HTTP/2 frames (WINDOW_UPDATE frames,
// interleaved with zero-length HEADERS/DATA frame headers for low odd stream ids):
// adversarial content for any read that starts mid-frame.
func framesBody(n int, k byte) []byte {
	unit := []byte{0, 0, 4, 0x8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x0, 0x1, 0, 0, 0, 3, 0, 0, 0, 0x1, 0x4, 0, 0, 0, 7}
	b := make([]byte, 0, n+len(unit))
	for len(b) < n {
		b = append(b, unit...)
	}
	b = b[:n]
	b[0] = k
	return b
}

// finals writes two whole requests after the scenario's writes (stream ids sid and
// sid+2), returned as chunks to feed after every dispatch order, and adds them to want.
// A request whose header block is in a write the alignment rule drops is
// counted when a later committed HEADERS skips its stream id, so something must come
// after the permuted events for every request to be countable; two, because the first
// may itself break the chain (dispatched after an anchor older than its predecessor).
func (b *permBuilder) finals(sid uint32, want map[string][]byte) []Chunk {
	var out []Chunk
	for i, ts := range []uint64{150, 160} {
		path := fmt.Sprintf("/final%d", i)
		body := jsonBody(300+i, byte(i))
		for _, l := range b.sim.write(b.t, ts, concatBytes(headersFrameBytes(b.t, sid+uint32(2*i), b.enc.block(b.t, h2Fields(path, withCL(len(body)))), false, true), dataFrameBytes(b.t, sid+uint32(2*i), body, true))) {
			out = append(out, lineChunk(b.t, l))
		}
		want[path] = body
	}
	return out
}

func newPermBuilder(t *testing.T, body bodyGen) (*permBuilder, [][]byte, []byte) {
	enc := newTestHPACKEncoder()
	sim := &ecapSim{uuid: "c"}
	b0 := body(500, 9)
	req0 := concatBytes(headersFrameBytes(t, 1, enc.block(t, h2Fields("/zero", withCL(len(b0)))), false, true), dataFrameBytes(t, 1, b0, true))
	pre := sim.write(t, 100, concatBytes([]byte(h2TestPreface), req0))
	return &permBuilder{t: t, sim: sim, enc: enc}, pre, b0
}

func permScenarios(t *testing.T, body bodyGen) []permScenario {
	t.Helper()
	var out []permScenario
	ctl := concatBytes(windowUpdateFrame(0, 1000), windowUpdateFrame(1, 1000))

	{ // grpc-go 32KiB flush cutting the last DATA frame, re-fired, then the next request
		b, pre, b0 := newPermBuilder(t, body)
		env1 := grpcEnvelope(false, body(40*1024+20, 1))
		env3 := grpcEnvelope(false, body(1024+20, 3))
		req1 := grpcGoRequest(t, b.enc, 3, "/one", env1)
		req3 := grpcGoRequest(t, b.enc, 5, "/three", env3)
		b.write(110, req1[:32768]) // 2 chunks
		b.write(115, req1[:32768]) // re-fire, 2 chunks
		b.write(120, req1[32768:])
		b.write(130, req3)
		b.write(140, ctl)
		want := map[string][]byte{"/zero": b0, "/one": env1, "/three": env3}
		out = append(out, permScenario{"grpc-go flush + re-fire", pre, b.events, b.finals(7, want), want})
	}
	{ // a DATA frame larger than 16KiB cut mid-way; its rest spans two successor chunks
		b, pre, b0 := newPermBuilder(t, body)
		big, b3 := body(40000, 1), body(2000, 3)
		h1 := headersFrameBytes(t, 3, b.enc.block(t, h2Fields("/one", withCL(len(big)))), false, true)
		d1 := dataFrameBytes(t, 3, big, true)
		req3 := concatBytes(headersFrameBytes(t, 5, b.enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true), dataFrameBytes(t, 5, b3, true))
		w1 := concatBytes(h1, d1[:10000])
		b.write(110, w1)
		b.write(115, w1)         // re-fire
		b.write(120, d1[10000:]) // 2 chunks
		b.write(130, req3)
		b.write(140, ctl)
		want := map[string][]byte{"/zero": b0, "/one": big, "/three": b3}
		out = append(out, permScenario{"big frame tail over two chunks + re-fire", pre, b.events, b.finals(7, want), want})
	}
	for _, cut := range []int{5, 20} { // a write ending inside a HEADERS frame (header / block), re-fired
		b, pre, b0 := newPermBuilder(t, body)
		b1, b3, b5 := body(1000, 1), body(1000, 3), body(1000, 5)
		req1 := concatBytes(headersFrameBytes(t, 3, b.enc.block(t, h2Fields("/one", withCL(len(b1)))), false, true), dataFrameBytes(t, 3, b1, true))
		h3 := headersFrameBytes(t, 5, b.enc.block(t, h2Fields("/three", withCL(len(b3)))), false, true)
		req5 := concatBytes(headersFrameBytes(t, 7, b.enc.block(t, h2Fields("/five", withCL(len(b5)))), false, true), dataFrameBytes(t, 7, b5, true))
		w1 := concatBytes(req1, h3[:cut])
		b.write(110, w1)
		b.write(115, w1) // re-fire
		b.write(120, concatBytes(h3[cut:], dataFrameBytes(t, 5, b3, true)))
		b.write(130, req5)
		b.write(140, ctl)
		want := map[string][]byte{"/zero": b0, "/one": b1, "/three": b3, "/five": b5}
		out = append(out, permScenario{fmt.Sprintf("write ends %d bytes into HEADERS + re-fire", cut), pre, b.events, b.finals(9, want), want})
	}
	return out
}

// chunksInOrder reports whether order keeps every write's chunks in their own order.
func chunksInOrder(ev []permEvent, order []int) bool {
	last := map[int]int{}
	for _, i := range order {
		if j, ok := last[ev[i].write]; ok && j > i {
			return false
		}
		last[ev[i].write] = i
	}
	return true
}

// permTally sums one scenario's results over its body variants.
type permTally struct {
	variants, orders, feasible, allEmitted, contentBad, identityBad int
}

func TestWriteBoundaryDispatchPermutations(t *testing.T) {
	type bodyCase struct {
		name   string
		gen    bodyGen
		binary bool
	}
	cases := []bodyCase{{"ascii", jsonBody, false}, {"frames", framesBody, true}}
	seeds := 200 // >= 200 binary and 200 low-byte bodies: the full set
	if raceEnabled {
		seeds = 20
	}
	if testing.Short() {
		seeds = 10
	}
	for seed := 1; seed <= seeds; seed++ {
		cases = append(cases, bodyCase{fmt.Sprintf("binary/%d", seed), binaryBody(int64(seed), false), true})
		cases = append(cases, bodyCase{fmt.Sprintf("low-bytes/%d", seed), binaryBody(int64(seed), true), true})
	}
	totals := map[string]*permTally{}
	var names []string
	for _, bc := range cases {
		for _, sc := range permScenarios(t, bc.gen) {
			key := sc.name
			if bc.binary {
				key += " [binary]"
			} else {
				key += " [ascii]"
			}
			tl := totals[key]
			if tl == nil {
				tl = &permTally{}
				totals[key] = tl
				names = append(names, key)
			}
			tl.variants++
			runPermScenario(t, bc.name, sc, !bc.binary, tl)
		}
	}
	for _, n := range names {
		tl := totals[n]
		t.Logf("%s: %d body variants, %d orders run (%d feasible); feasible orders with every request emitted: %d; corrupt/duplicate emissions: %d; accounting violations: %d",
			n, tl.variants, tl.orders, tl.feasible, tl.allEmitted, tl.contentBad, tl.identityBad)
	}
}

// runPermScenario feeds sc's events in every feasible dispatch order (and, with
// allOrders, every order at all) and checks: no emitted record differs from what was
// sent or is emitted twice (every order run); every request counted exactly once
// (every feasible order).
func runPermScenario(t *testing.T, body string, sc permScenario, allOrders bool, tl *permTally) {
	t.Helper()
	reported := 0
	fail := func(format string, args ...any) {
		if reported < 3 {
			reported++
			t.Errorf("%s / %s: "+format, append([]any{sc.name, body}, args...)...)
		}
	}
	run := func(order []int) {
		tl.orders++
		feasible := chunksInOrder(sc.events, order)
		if feasible {
			tl.feasible++
		}
		a, out := newTestAdapterOut(Config{})
		for _, l := range sc.pre {
			if err := a.HandleLine(l); err != nil {
				t.Fatal(err)
			}
		}
		for _, i := range order {
			if err := a.HandleChunk(sc.events[i].chunk); err != nil {
				t.Fatal(err)
			}
		}
		for _, ch := range sc.post {
			if err := a.HandleChunk(ch); err != nil {
				t.Fatal(err)
			}
		}
		a.Finish()
		got := map[string]bool{}
		for _, r := range readRecords(t, out) {
			p := r.Payload
			var method, path string
			fmt.Sscanf(string(p[:bytes.Index(p, []byte("\r\n"))]), "%s %s", &method, &path)
			b := p[bytes.Index(p, []byte("\r\n\r\n"))+4:]
			if got[path] {
				tl.contentBad++
				fail("order %v: %s emitted twice", order, path)
			}
			got[path] = true
			if w, ok := sc.want[path]; !ok || !bytes.Equal(w, b) {
				tl.contentBad++
				fail("order %v: %s emitted with a body that differs from what was sent", order, path)
			}
		}
		if !feasible {
			return
		}
		s := a.Stats()
		if sum := s.Emitted + s.LostStreams + s.OutOfOrder + s.Partial + s.AuthorityMismatch; sum != int64(len(sc.want)) {
			tl.identityBad++
			fail("order %v: accounted %d (emitted=%d lost=%d ooo=%d partial=%d), want %d", order, sum, s.Emitted, s.LostStreams, s.OutOfOrder, s.Partial, len(sc.want))
		}
		if int(s.Emitted) == len(sc.want) {
			tl.allEmitted++
		}
	}
	if allOrders {
		permute(len(sc.events), run)
	} else {
		permuteFeasible(sc.events, run)
	}
}
