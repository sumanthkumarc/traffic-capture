package adapter

// An adversarial anchor scenario, kept as a permanent test. A request body (the victim, sid 5) embeds complete client
// frames F; the hooked write boundaries are placed so that one write is exactly F ("exact"
// arm) or F plus some more body bytes ("control" arm). If F is ever parsed as frames, a
// fake HEADERS emits a request nobody sent, and a fake indexing header block corrupts the
// HPACK table for every later real request. A one-write anchor test committed F in
// 328 of 480 orders per exact arm; the two-write commit must never commit it, because the
// write after F continues the victim's body (it starts mid-frame relative to F's framing).
//
// Each case is dispatched in these order classes (in order, 3 uniform
// interleavings, 3 in-order-with-adjacent-swaps, and "F's successor first"), with no loss
// (the reorder buffer resolves everything) and with the write just before F lost (the
// connection is then UNALIGNED when F is decided: the held writes time out and are offered
// to the anchor path). Two whole final requests come last.

import (
	"bytes"
	"fmt"
	"math/rand"
	"strconv"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// advCase is one adversarial connection: rc (writes in TS order, the last two the
// finals), the index of the fake write F and of the write before it.
type advCase struct {
	rc            rndCase
	fake, beforeF int
}

func buildAdvCase(t *testing.T, seed int64, kind int, sidF uint32, exact bool) advCase {
	t.Helper()
	r := rand.New(rand.NewSource(seed))
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	block := func(fields []hpack.HeaderField) []byte {
		hbuf.Reset()
		for _, f := range fields {
			if err := enc.WriteField(f); err != nil {
				t.Fatal(err)
			}
		}
		return append([]byte(nil), hbuf.Bytes()...)
	}
	randBytes := func(n int) []byte {
		b := make([]byte, n)
		r.Read(b)
		return b
	}
	var ac advCase
	request := func(sid uint32, body []byte) []byte {
		rq := rndReq{sid: sid, path: fmt.Sprintf("/adv/R%d-%d", sid, seed), authority: "bench.local:9443", body: body,
			headers: []hpack.HeaderField{{Name: "content-type", Value: "application/octet-stream"}, {Name: "content-length", Value: strconv.Itoa(len(body))}}}
		if r.Intn(2) == 0 {
			rq.headers = append(rq.headers, hpack.HeaderField{Name: "x-request-id", Value: fmt.Sprintf("%016x", r.Uint64())})
		}
		ac.rc.reqs = append(ac.rc.reqs, rq)
		fields := append([]hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"}, {Name: ":path", Value: rq.path}, {Name: ":authority", Value: rq.authority}}, rq.headers...)
		return concatBytes(rawFrame(0x1, 0x4, sid, block(fields)), rawFrame(0x0, 0x1, sid, body))
	}
	var fake []byte
	switch kind {
	case 0: // HEADERS sidF END_STREAM|END_HEADERS, static block GET / https
		fake = rawFrame(0x1, 0x5, sidF, []byte{0x82, 0x84, 0x87})
	case 1: // HEADERS sidF with incremental-indexing literals, then DATA END_STREAM
		var fb bytes.Buffer
		fe := hpack.NewEncoder(&fb)
		for _, f := range []hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/fake"}, {Name: ":authority", Value: "evil.local"}} {
			if err := fe.WriteField(f); err != nil {
				t.Fatal(err)
			}
		}
		fake = concatBytes(rawFrame(0x1, 0x4, sidF, fb.Bytes()), rawFrame(0x0, 0x1, sidF, []byte(`{"fake":1}`)))
	case 2: // control frames only: SETTINGS ack, PING
		fake = concatBytes(rawFrame(0x4, 0x1, 0, nil), rawFrame(0x6, 0, 0, randBytes(8)))
	case 3: // a non-final DATA frame for the open victim stream
		fake = rawFrame(0x0, 0, 5, randBytes(20))
	}

	var datas [][]byte
	cutInto := func(b []byte) {
		k := 1 + r.Intn(3)
		cuts := []int{0}
		for i := 1; i < k; i++ {
			cuts = append(cuts, 1+r.Intn(len(b)-1))
		}
		cuts = append(cuts, len(b))
		for i := 1; i < len(cuts); i++ {
			if cuts[i] < cuts[i-1] {
				cuts[i], cuts[i-1] = cuts[i-1], cuts[i]
			}
		}
		for i := 1; i < len(cuts); i++ {
			if cuts[i] > cuts[i-1] {
				datas = append(datas, b[cuts[i-1]:cuts[i]])
			}
		}
	}
	datas = append(datas, concatBytes([]byte(h2Preface), rawFrame(0x4, 0, 0, []byte{0, 0x4, 0, 0x40, 0, 0})))
	cutInto(request(1, randBytes(200+r.Intn(2800))))
	cutInto(request(3, randBytes(200+r.Intn(2800))))
	pre, post := randBytes(300+r.Intn(1700)), randBytes(300+r.Intn(700))
	victim := request(5, concatBytes(pre, fake, post))
	fStart := len(victim) - len(post) - len(fake)
	fEnd := fStart + len(fake)
	if !exact {
		fEnd += 50 + r.Intn(200)
	}
	ac.beforeF = len(datas)
	datas = append(datas, victim[:fStart])
	ac.fake = len(datas)
	datas = append(datas, victim[fStart:fEnd], victim[fEnd:])
	datas = append(datas, request(7, randBytes(100+r.Intn(900))), request(9, randBytes(100+r.Intn(900))))
	datas = append(datas, request(11, []byte(`{"final":11}`)), request(13, []byte(`{"final":13}`)))

	ts, prev := uint64(1000), uint64(0)
	for _, d := range datas {
		w := rndWrite{ts: ts, data: d}
		for off, seg := 0, 0; off < len(d); off, seg = off+ecaptureMaxChunk, seg+1 {
			end := min(off+ecaptureMaxChunk, len(d))
			w.chunks = append(w.chunks, Chunk{Conn: "c", TS: ts, HasTS: true, Data: d[off:end],
				LastOfWrite: end == len(d), HasLastOfWrite: true, PrevTS: prev, HasPrevTS: true, Seg: seg, HasSeg: true})
		}
		ac.rc.writes = append(ac.rc.writes, w)
		prev = ts
		ts += 10
	}
	ac.rc.finals = 2
	return ac
}

// advOrder returns the dispatch order for class cls (0 in order, 1 uniform, 2 adjacent
// swaps, 3 F's successor first), without the events of write lose (-1: none).
func advOrder(r *rand.Rand, ac advCase, cls, lose int) [][2]int {
	var ev [][2]int
	if cls == 3 {
		nw := len(ac.rc.writes) - 2
		for i := 0; i < nw; i++ {
			switch i {
			case ac.fake:
				continue
			case ac.fake + 1:
				for _, j := range []int{ac.fake + 1, ac.fake} {
					for k := range ac.rc.writes[j].chunks {
						ev = append(ev, [2]int{j, k})
					}
				}
				continue
			}
			for k := range ac.rc.writes[i].chunks {
				ev = append(ev, [2]int{i, k})
			}
		}
		for i := nw; i < len(ac.rc.writes); i++ {
			for k := range ac.rc.writes[i].chunks {
				ev = append(ev, [2]int{i, k})
			}
		}
	} else {
		ev = rndOrder(r, ac.rc, cls)
	}
	if lose < 0 {
		return ev
	}
	out := ev[:0:0]
	for _, e := range ev {
		if e[0] != lose {
			out = append(out, e)
		}
	}
	return out
}

type advTally struct {
	orders, fakeCommitted, contentBad, identityBad, tails, emitted, requests int
}

func TestAlignAdversarialAnchors(t *testing.T) {
	seeds := 60
	if raceEnabled || testing.Short() {
		seeds = 8
	}
	type arm struct {
		kind  int
		sidF  uint32
		exact bool
		loss  bool
	}
	var arms []arm
	for _, exact := range []bool{true, false} {
		for _, loss := range []bool{false, true} {
			for kind := 0; kind < 4; kind++ {
				for _, sidF := range []uint32{7, 9} {
					arms = append(arms, arm{kind, sidF, exact, loss})
				}
			}
		}
	}
	var total advTally
	for _, am := range arms {
		var tl advTally
		reported := 0
		for seed := int64(1); seed <= int64(seeds); seed++ {
			ac := buildAdvCase(t, seed*100+int64(am.kind*10)+int64(am.sidF), am.kind, am.sidF, am.exact)
			fakeTS := ac.rc.writes[ac.fake].ts
			r := rand.New(rand.NewSource(seed))
			for _, cls := range []int{0, 1, 1, 1, 2, 2, 2, 3} {
				lose := -1
				if am.loss {
					lose = ac.beforeF
				}
				order := advOrder(r, ac, cls, lose)
				fail := func(format string, args ...any) {
					if reported < 3 {
						reported++
						t.Errorf("arm %+v seed %d class %d: "+format, append([]any{am, seed, cls}, args...)...)
					}
				}
				clk := newTestClock()
				a, out := newTestAdapterOut(Config{Now: clk.now})
				committed := false
				anchorHook = func(_ *conn, ts uint64) {
					if ts == fakeTS {
						committed = true
					}
				}
				nw := len(ac.rc.writes) - 2
				for i, e := range order {
					if e[0] >= nw && (i == 0 || order[i-1][0] < nw) {
						clk.add(2 * DefaultHoldTimeout) // anything still held times out at the finals
					}
					if err := a.HandleChunk(ac.rc.writes[e[0]].chunks[e[1]]); err != nil {
						t.Fatal(err)
					}
				}
				a.Finish()
				anchorHook = nil
				s := a.Stats()
				tl.orders++
				tl.requests += len(ac.rc.reqs)
				tl.emitted += int(s.Emitted)
				if committed {
					tl.fakeCommitted++
					fail("the fake write F was committed as an anchor")
				}
				omitted, ok := checkRndRecords(ac.rc, out, fail)
				if !ok || omitted > s.HdrUnknown {
					tl.contentBad++
				}
				if s.UncountableTails > 0 {
					tl.tails++
				} else if sum := s.Emitted + s.LostStreams + s.OutOfOrder + s.Partial + s.AuthorityMismatch; sum != int64(len(ac.rc.reqs)) {
					tl.identityBad++
					fail("accounted %d (emitted=%d lost=%d ooo=%d partial=%d), want %d", sum, s.Emitted, s.LostStreams, s.OutOfOrder, s.Partial, len(ac.rc.reqs))
				}
			}
		}
		name := "control"
		if am.exact {
			name = "exact"
		}
		loss := "no loss"
		if am.loss {
			loss = "write before F lost"
		}
		t.Logf("%s, kind %d, sidF %d, %s: %d orders, fake committed %d, invented/duplicate/corrupt %d, identity violations %d, uncountable tails %d, emitted %d/%d",
			name, am.kind, am.sidF, loss, tl.orders, tl.fakeCommitted, tl.contentBad, tl.identityBad, tl.tails, tl.emitted, tl.requests)
		total.orders += tl.orders
		total.fakeCommitted += tl.fakeCommitted
		total.contentBad += tl.contentBad
		total.identityBad += tl.identityBad
		total.tails += tl.tails
	}
	t.Logf("total: %d orders, fake committed %d, invented/duplicate/corrupt %d, identity violations %d, uncountable tails %d",
		total.orders, total.fakeCommitted, total.contentBad, total.identityBad, total.tails)
}
