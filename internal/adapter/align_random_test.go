package adapter

// Randomized dispatch-order test of the staged-anchor alignment rule, with the reorder
// buffer in front of it.
//
// Each case is one HTTP/2 client connection: the preface write, then gRPC and
// content-length requests whose frames (DATA frames up to ~66KB, header blocks split
// into CONTINUATION frames, interleaved control frames, multiplexed streams) are cut
// into hooked writes at random positions, some writes re-fired by ecapture, some events
// delivered twice, and three final whole-frame requests. Its events are dispatched in
// random feasible orders (each write's chunks stay in Seg order: uniform interleavings,
// in-order with adjacent swaps, and uniform interleavings with events lost), the final
// requests always last so a loss anywhere before them is counted through the stream-id
// gap (three: the first may break the chain, the next two then commit as an anchor and
// its successor). Each order runs with random reorder-buffer bounds (caps from 1 write
// or a few KB, small enough to force bound breaks, up to the defaults) and timeout, on a
// test clock that advances a random amount per event, so timeouts fire too. For every
// order:
//   (a) every emitted record is a request the client sent, exactly (method, path,
//       headers less Authorization, body), emitted at most once;
//   (b) emitted + lost + outOfOrder + partial (+ authMismatch) == requests sent, whenever
//       UncountableTails is 0 (orders with an uncountable tail are counted separately).
// Header fields the tolerant HPACK decoder could not resolve after a decoder restart
// are left out of a record (Stats.HdrUnknown, pre-existing behaviour): a record may
// omit sent headers, never carry one that wasn't sent, and at most HdrUnknown records do.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

type rndReq struct {
	sid       uint32
	path      string
	authority string
	headers   []hpack.HeaderField // regular headers, as sent
	body      []byte
}

type rndWrite struct {
	ts     uint64
	data   []byte
	whole  bool // starts and ends on a frame boundary
	refire bool
	maxSid uint32 // highest client stream id in frames that started before this write
	chunks []Chunk
}

type rndCase struct {
	reqs   []rndReq
	writes []rndWrite // TS order; the last `finals` are the final whole requests
	finals int
}

func rawFrame(typ, flags byte, sid uint32, payload []byte) []byte {
	b := make([]byte, 9, 9+len(payload))
	b[0], b[1], b[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	b[3], b[4] = typ, flags
	binary.BigEndian.PutUint32(b[5:], sid&0x7fffffff)
	return append(b, payload...)
}

type bodyKind int

const (
	bodyProto bodyKind = iota
	bodyLowBytes
	bodyFrames
	bodyJSON
)

func (k bodyKind) String() string {
	return [...]string{"protobuf-like", "low-bytes", "embedded-frames", "json"}[k]
}

func putVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

// protoLike is protobuf-shaped bytes: small field tags, small varints, fixed64 fields
// that are mostly zero, length-delimited fields holding zero runs or nested messages.
func protoLike(r *rand.Rand, n int, depth int) []byte {
	var b []byte
	for len(b) < n {
		field := uint64(1 + r.Intn(15))
		switch r.Intn(5) {
		case 0, 1: // varint
			b = putVarint(b, field<<3|0)
			b = putVarint(b, uint64(r.Intn(300)))
		case 2: // fixed64, mostly zero
			b = putVarint(b, field<<3|1)
			var v [8]byte
			if r.Intn(3) == 0 {
				v[0] = byte(r.Intn(10))
			}
			b = append(b, v[:]...)
		case 3: // length-delimited
			m := r.Intn(64)
			var inner []byte
			if depth < 2 && r.Intn(2) == 0 {
				inner = protoLike(r, m, depth+1)
			} else {
				inner = make([]byte, m) // zero run
			}
			b = putVarint(b, field<<3|2)
			b = putVarint(b, uint64(len(inner)))
			b = append(b, inner...)
		case 4: // fixed32
			b = putVarint(b, field<<3|5)
			b = append(b, byte(r.Intn(5)), 0, 0, 0)
		}
	}
	return b[:n]
}

// clientFrameish returns one or a few back-to-back frames a client could send (the
// bytes a misaligned read is most likely to accept).
func clientFrameish(r *rand.Rand) []byte {
	var out []byte
	for i := 0; i < 1+r.Intn(3); i++ {
		sid := uint32(1 + 2*r.Intn(8))
		switch r.Intn(5) {
		case 0:
			out = append(out, rawFrame(0x1, 0x5, sid, []byte{0x82, 0x84, 0x87})...) // GET / https
		case 1:
			out = append(out, rawFrame(0x4, 0, 0, nil)...)
		case 2:
			out = append(out, rawFrame(0x8, 0, 0, []byte{0, 0, 0x10, 0})...)
		case 3:
			p := make([]byte, r.Intn(20))
			r.Read(p)
			out = append(out, rawFrame(0x0, byte(r.Intn(2)), sid, p)...)
		case 4:
			out = append(out, rawFrame(0x6, 0, 0, make([]byte, 8))...)
		}
	}
	return out
}

func genBody(r *rand.Rand, kind bodyKind, n int) []byte {
	switch kind {
	case bodyProto:
		return protoLike(r, n, 0)
	case bodyLowBytes:
		b := make([]byte, n)
		for i := range b {
			if r.Intn(4) != 0 {
				b[i] = byte(r.Intn(10))
			} else {
				b[i] = byte(r.Intn(256))
			}
		}
		return b
	case bodyFrames:
		b := make([]byte, 0, n+64)
		for len(b) < n {
			if r.Intn(3) == 0 {
				b = append(b, clientFrameish(r)...)
				continue
			}
			p := make([]byte, 1+r.Intn(400))
			r.Read(p)
			b = append(b, p...)
		}
		return b[:n]
	default:
		var b strings.Builder
		b.WriteString(`{"items":[`)
		for i := 0; b.Len() < n; i++ {
			fmt.Fprintf(&b, `{"id":%d,"name":"item-%x","v":%d},`, i, r.Int63(), r.Intn(1000))
		}
		return []byte(b.String())[:n]
	}
}

func grpcEnvelopes(r *rand.Rand, kind bodyKind, n int) []byte {
	var out []byte
	for i, k := 0, 1+r.Intn(3); i < k; i++ {
		m := genBody(r, kind, max(1, n/k))
		out = append(out, 0, byte(len(m)>>24), byte(len(m)>>16), byte(len(m)>>8), byte(len(m)))
		out = append(out, m...)
	}
	return out
}

// randomBodySize: mostly small, sometimes up to ~150KB (several DATA frames).
func randomBodySize(r *rand.Rand) int {
	switch r.Intn(4) {
	case 0:
		return 1 + r.Intn(300)
	case 1:
		return 300 + r.Intn(5000)
	case 2:
		return 5000 + r.Intn(40000)
	default:
		return 40000 + r.Intn(110000)
	}
}

type rndFrame struct {
	b   []byte
	sid uint32 // client stream id, 0 for a control frame
}

func buildRndCase(t *testing.T, seed int64, kind bodyKind) rndCase {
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
	var rc rndCase
	newReq := func(i int, sid uint32, final bool) (rndReq, []hpack.HeaderField) {
		rq := rndReq{sid: sid, path: fmt.Sprintf("/svc.Echo/R%d-%d", i, seed), authority: "bench.local:9443"}
		grpc := !final && r.Intn(2) == 0
		switch {
		case final:
			rq.body = genBody(r, bodyJSON, 50+r.Intn(200))
		case grpc:
			rq.body = grpcEnvelopes(r, kind, randomBodySize(r))
		default:
			rq.body = genBody(r, kind, randomBodySize(r))
		}
		if grpc {
			rq.headers = append(rq.headers, hpack.HeaderField{Name: "content-type", Value: "application/grpc"},
				hpack.HeaderField{Name: "te", Value: "trailers"}, hpack.HeaderField{Name: "user-agent", Value: "grpc-go/1.70.0"})
			if r.Intn(2) == 0 {
				rq.headers = append(rq.headers, hpack.HeaderField{Name: "grpc-timeout", Value: fmt.Sprintf("%dm", 100+r.Intn(5000))})
			}
		} else {
			rq.headers = append(rq.headers, hpack.HeaderField{Name: "content-type", Value: "application/octet-stream"},
				hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(rq.body))})
		}
		if r.Intn(2) == 0 {
			rq.headers = append(rq.headers, hpack.HeaderField{Name: "authorization", Value: "Basic ZHVtbXk6ZHVtbXk="})
		}
		if r.Intn(3) == 0 {
			rq.headers = append(rq.headers, hpack.HeaderField{Name: "x-request-id", Value: fmt.Sprintf("%016x", r.Uint64())})
		}
		fields := []hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"}, {Name: ":path", Value: rq.path}, {Name: ":authority", Value: rq.authority}}
		return rq, append(fields, rq.headers...)
	}
	headerFrames := func(sid uint32, blk []byte) []rndFrame {
		var fs []rndFrame
		parts := [][]byte{blk}
		if len(blk) > 4 && r.Intn(4) == 0 {
			k := 1 + r.Intn(len(blk)-1)
			parts = [][]byte{blk[:k], blk[k:]}
		}
		for i, p := range parts {
			flags := byte(0)
			if i == len(parts)-1 {
				flags |= 0x4
			}
			typ := byte(0x1)
			if i > 0 {
				typ = 0x9
			}
			fs = append(fs, rndFrame{rawFrame(typ, flags, sid, p), sid})
		}
		return fs
	}
	dataFrames := func(sid uint32, body []byte) []rndFrame {
		var fs []rndFrame
		for off := 0; off < len(body); {
			n := 1 + r.Intn(66000)
			if r.Intn(2) == 0 {
				n = 16384
			}
			end := min(off+n, len(body))
			flags := byte(0)
			if end == len(body) {
				flags = 0x1
			}
			fs = append(fs, rndFrame{rawFrame(0x0, flags, sid, body[off:end]), sid})
			off = end
		}
		return fs
	}
	control := func() rndFrame {
		switch r.Intn(3) {
		case 0:
			return rndFrame{rawFrame(0x8, 0, 0, []byte{0, 0x1, 0, 0}), 0}
		case 1:
			p := make([]byte, 8)
			r.Read(p)
			return rndFrame{rawFrame(0x6, 0x1, 0, p), 0}
		default:
			return rndFrame{rawFrame(0x4, 0x1, 0, nil), 0}
		}
	}

	// The main stream: preface, SETTINGS, WINDOW_UPDATE, then nReq requests whose frames
	// are merged: header blocks in stream-id (= HPACK encoding) order, each block's frames
	// back to back, DATA of up to 3 open streams interleaved, control frames between.
	nReq := 3 + r.Intn(5)
	type pend struct{ frames []rndFrame }
	var open []*pend
	var frames []rndFrame
	frames = append(frames, rndFrame{rawFrame(0x4, 0, 0, []byte{0, 0x4, 0, 0x40, 0, 0}), 0}, rndFrame{rawFrame(0x8, 0, 0, []byte{0, 0xf, 0, 1}), 0})
	next := 0
	for next < nReq || len(open) > 0 {
		switch {
		case r.Intn(8) == 0:
			frames = append(frames, control())
		case next < nReq && (len(open) == 0 || (len(open) < 3 && r.Intn(3) == 0)):
			sid := uint32(1 + 2*next)
			rq, fields := newReq(next, sid, false)
			rc.reqs = append(rc.reqs, rq)
			frames = append(frames, headerFrames(sid, block(fields))...)
			open = append(open, &pend{dataFrames(sid, rq.body)})
			next++
		default:
			i := r.Intn(len(open))
			frames = append(frames, open[i].frames[0])
			open[i].frames = open[i].frames[1:]
			if len(open[i].frames) == 0 {
				open = append(open[:i], open[i+1:]...)
			}
		}
	}
	var stream []byte
	starts := map[int]bool{0: true}
	sidAt := []uint32{} // highest stream id of frames starting at or before each frame start
	startOff := []int{}
	maxSid := uint32(0)
	stream = append(stream, h2Preface...)
	for _, f := range frames {
		starts[len(stream)] = true
		startOff = append(startOff, len(stream))
		stream = append(stream, f.b...)
		if f.sid > maxSid {
			maxSid = f.sid
		}
		sidAt = append(sidAt, maxSid)
	}
	starts[len(stream)] = true
	maxSidBefore := func(off int) uint32 { // highest sid of frames starting before off
		m := uint32(0)
		for i, so := range startOff {
			if so < off {
				m = sidAt[i]
			}
		}
		return m
	}

	// Cut it into writes.
	var datas [][]byte
	var wholes []bool
	var maxSids []uint32
	pos := 0
	firstEnd := len(h2Preface) + 15 + 13 // preface + SETTINGS + WINDOW_UPDATE: one write, as Go clients send it
	if r.Intn(4) == 0 {                  // clients write the preface whole; what follows it may be cut anywhere
		firstEnd = len(h2Preface) + r.Intn(len(stream)-len(h2Preface)+1)
	}
	for pos < len(stream) {
		var cut int
		if pos == 0 {
			cut = firstEnd
		} else {
			switch x := r.Intn(20); {
			case x < 7: // a frame boundary within the next 48KiB
				var cands []int
				for o := range starts {
					if o > pos && o <= pos+48<<10 {
						cands = append(cands, o)
					}
				}
				sort.Ints(cands) // map order is random: keep each seed reproducible
				if len(cands) > 0 {
					cut = cands[r.Intn(len(cands))]
				} else {
					cut = pos + 1 + r.Intn(40000)
				}
			case x < 10: // a grpc-go 32KiB buffer flush
				cut = pos + 32768
			case x < 12:
				cut = pos + 1 + r.Intn(100)
			default:
				cut = pos + 1 + r.Intn(40000)
			}
		}
		cut = min(cut, len(stream))
		datas = append(datas, stream[pos:cut])
		wholes = append(wholes, starts[pos] && starts[cut])
		maxSids = append(maxSids, maxSidBefore(pos))
		pos = cut
	}
	// The final requests, one whole write each.
	rc.finals = 3
	for i := 0; i < rc.finals; i++ {
		sid := uint32(1 + 2*(nReq+i))
		rq, fields := newReq(nReq+i, sid, true)
		rc.reqs = append(rc.reqs, rq)
		var w []byte
		for _, f := range headerFrames(sid, block(fields)) {
			w = append(w, f.b...)
		}
		for _, f := range dataFrames(sid, rq.body) {
			w = append(w, f.b...)
		}
		datas = append(datas, w)
		wholes = append(wholes, true)
		maxSids = append(maxSids, sid-2)
	}

	// TS order, with re-fires (a copy of a write right after it: new TS, Prev = the
	// original; the real successor's Prev is the copy).
	ts, prev := uint64(1000), uint64(0)
	add := func(d []byte, whole, refire bool, ms uint32) {
		w := rndWrite{ts: ts, data: d, whole: whole, refire: refire, maxSid: ms}
		for off, seg := 0, 0; off < len(d); off, seg = off+ecaptureMaxChunk, seg+1 {
			end := min(off+ecaptureMaxChunk, len(d))
			w.chunks = append(w.chunks, Chunk{Conn: "c", TS: ts, HasTS: true, Data: d[off:end],
				LastOfWrite: end == len(d), HasLastOfWrite: true, PrevTS: prev, HasPrevTS: true, Seg: seg, HasSeg: true})
		}
		rc.writes = append(rc.writes, w)
		prev = ts
		ts += 10
	}
	for i, d := range datas {
		add(d, wholes[i], false, maxSids[i])
		if i > 0 && i < len(datas)-rc.finals && r.Intn(12) == 0 {
			add(d, wholes[i], true, maxSids[i])
		}
	}
	return rc
}

// rndOrder returns a feasible dispatch order of rc's events (write index, chunk index),
// the final writes last; mode 0: in TS order; 1: uniform interleaving; 2: in order
// with adjacent swaps; 3: uniform interleaving with about one event in 30 lost (never
// the first write's). Some events are delivered a second time, later.
func rndOrder(r *rand.Rand, rc rndCase, mode int) [][2]int {
	nw := len(rc.writes) - rc.finals
	var ev [][2]int
	switch mode {
	case 1, 3:
		nextChunk := make([]int, nw)
		remaining := 0
		for i := 0; i < nw; i++ {
			remaining += len(rc.writes[i].chunks)
		}
		for remaining > 0 {
			k := r.Intn(remaining)
			for i := 0; i < nw; i++ {
				left := len(rc.writes[i].chunks) - nextChunk[i]
				if k < left {
					ev = append(ev, [2]int{i, nextChunk[i]})
					nextChunk[i]++
					break
				}
				k -= left
			}
			remaining--
		}
	default:
		for i := 0; i < nw; i++ {
			for j := range rc.writes[i].chunks {
				ev = append(ev, [2]int{i, j})
			}
		}
		if mode == 2 {
			for i := 0; i+1 < len(ev); i++ {
				if ev[i][0] != ev[i+1][0] && r.Intn(5) == 0 {
					ev[i], ev[i+1] = ev[i+1], ev[i]
					i++
				}
			}
		}
	}
	if mode == 3 {
		// (Not the preface write's: without it the connection looks like a mid-stream
		// attach, whose earlier requests are outside the identity by design.)
		kept := ev[:0:0]
		for _, e := range ev {
			if e[0] == 0 || r.Intn(30) != 0 {
				kept = append(kept, e)
			}
		}
		ev = kept
	}
	if mode != 0 && len(ev) > 0 {
		for i := 0; i < len(ev); i++ {
			if r.Intn(40) == 0 {
				at := i + 1 + r.Intn(len(ev)-i)
				ev = append(ev[:at], append([][2]int{ev[i]}, ev[at:]...)...)
			}
		}
	}
	for i := nw; i < len(rc.writes); i++ {
		for j := range rc.writes[i].chunks {
			ev = append(ev, [2]int{i, j})
		}
	}
	return ev
}

type rndTally struct {
	cases, orders, requests, emitted, partial, lost, ooo int64
	breaks, anchors, hdrUnknown, omitted                 int64
	holdBreaks, tails                                    int64
	contentBad, identityBad                              int64
	wholeWrites, wholeAccepted, cutWrites, cutAccepted   int64
	falseAnchors                                         int64 // anchors committed on a write not starting and ending on a frame boundary
}

// rndHoldConfig returns random reorder-buffer bounds: the defaults, or caps and a
// timeout small enough to force bound breaks and timeouts; step is how far the test
// clock advances per event.
func rndHoldConfig(r *rand.Rand, now func() time.Time) (cfg Config, step time.Duration) {
	cfg.Now = now
	if r.Intn(3) == 0 {
		return cfg, time.Duration(r.Intn(3)) * time.Millisecond
	}
	cfg.MaxHeldWrites = []int{1, 2, 3, 8, 0}[r.Intn(5)]
	cfg.MaxHeldBytes = []int{4 << 10, 20 << 10, 64 << 10, 0}[r.Intn(4)]
	cfg.MaxHeldBytesTotal = []int{16 << 10, 100 << 10, 0}[r.Intn(3)]
	cfg.HoldTimeout = []time.Duration{20 * time.Millisecond, 100 * time.Millisecond, 0}[r.Intn(3)]
	return cfg, time.Duration(r.Intn(15)) * time.Millisecond
}

// checkRndRecords applies assertion (a); it returns how many records omitted a header.
func checkRndRecords(rc rndCase, out *bytes.Buffer, fail func(string, ...any)) (omitted int64, ok bool) {
	byPath := map[string]*rndReq{}
	for i := range rc.reqs {
		byPath[rc.reqs[i].path] = &rc.reqs[i]
	}
	seen := map[string]bool{}
	ok = true
	for _, rec := range bytes.Split(out.Bytes(), []byte(payloadSeparator)) {
		if len(bytes.TrimSpace(rec)) == 0 {
			continue
		}
		nl := bytes.IndexByte(rec, '\n')
		p := rec[nl+1:]
		hdrEnd := bytes.Index(p, []byte("\r\n\r\n"))
		lines := strings.Split(string(p[:hdrEnd]), "\r\n")
		body := p[hdrEnd+4:]
		var method, path string
		fmt.Sscanf(lines[0], "%s %s", &method, &path)
		rq := byPath[path]
		if rq == nil || method != "POST" || seen[path] || !bytes.Equal(body, rq.body) {
			fail("record %q (body %d bytes) is not a request the client sent once (known=%v dup=%v)", lines[0], len(body), rq != nil, seen[path])
			ok = false
			continue
		}
		seen[path] = true
		want := map[string]int{}
		for _, f := range rq.headers {
			if f.Name != "authorization" && f.Name != "content-length" {
				want[f.Name+": "+f.Value]++
			}
		}
		missing := len(rq.headers)
		for _, f := range rq.headers {
			if f.Name == "authorization" || f.Name == "content-length" {
				missing--
			}
		}
		for _, h := range lines[1:] {
			switch {
			case strings.HasPrefix(h, "Host: "):
				if h != "Host: "+rq.authority {
					fail("%s: %q, want authority %s", path, h, rq.authority)
					ok = false
				}
			case strings.HasPrefix(h, "Content-Length: "):
				if h != "Content-Length: "+strconv.Itoa(len(rq.body)) {
					fail("%s: %q for a %d-byte body", path, h, len(rq.body))
					ok = false
				}
			case want[h] > 0:
				want[h]--
				missing--
			default:
				fail("%s: header %q was not sent (or is Authorization)", path, h)
				ok = false
			}
		}
		if missing > 0 {
			omitted++
		}
	}
	return omitted, ok
}

func TestAlignRandomized(t *testing.T) {
	seeds := 2000 // ~15s; the race detector slows it ~10x
	if raceEnabled {
		seeds = 100
	}
	if testing.Short() {
		seeds = 30
	}
	const ordersPerMode = 3
	var tl rndTally
	byKind := map[bodyKind]*rndTally{}
	for kind := bodyProto; kind <= bodyJSON; kind++ {
		kt := &rndTally{}
		byKind[kind] = kt
		for seed := int64(1); seed <= int64(seeds); seed++ {
			rc := buildRndCase(t, seed*10+int64(kind), kind)
			kt.cases++
			// The anchor test itself, on every write: whole writes must be accepted;
			// a write that does not start on a frame boundary should not be.
			for i, w := range rc.writes {
				c := &conn{maxSid: w.maxSid, synced: i > 0}
				acc := anchorable(c, w.data)
				if w.whole {
					kt.wholeWrites++
					if acc {
						kt.wholeAccepted++
					}
				} else {
					kt.cutWrites++
					if acc {
						kt.cutAccepted++
					}
				}
			}
			wholeTS := map[uint64]bool{}
			for _, w := range rc.writes {
				wholeTS[w.ts] = w.whole
			}
			r := rand.New(rand.NewSource(seed))
			reported := 0
			for mode := 0; mode < 4; mode++ {
				n := ordersPerMode
				if mode == 0 {
					n = 1
				}
				for k := 0; k < n; k++ {
					order := rndOrder(r, rc, mode)
					fail := func(format string, args ...any) {
						if reported < 3 {
							reported++
							t.Errorf("%s seed %d mode %d order %d: "+format, append([]any{kind, seed, mode, k}, args...)...)
						}
					}
					clk := newTestClock()
					cfg, step := rndHoldConfig(r, clk.now)
					a, out := newTestAdapterOut(cfg)
					anchorHook = func(_ *conn, ts uint64) {
						if !wholeTS[ts] {
							kt.falseAnchors++
						}
					}
					for _, e := range order {
						clk.add(step)
						if err := a.HandleChunk(rc.writes[e[0]].chunks[e[1]]); err != nil {
							t.Fatal(err)
						}
					}
					a.Finish()
					s := a.Stats()
					kt.holdBreaks += s.HoldBreaks
					kt.orders++
					kt.requests += int64(len(rc.reqs))
					kt.emitted += s.Emitted
					kt.partial += s.Partial
					kt.lost += s.LostStreams
					kt.ooo += s.OutOfOrder
					kt.breaks += s.ChainBreaks
					kt.anchors += s.Anchors
					kt.hdrUnknown += s.HdrUnknown
					omitted, ok := checkRndRecords(rc, out, fail)
					kt.omitted += omitted
					if !ok || omitted > s.HdrUnknown {
						kt.contentBad++
						if omitted > s.HdrUnknown {
							fail("%d records omit headers, HdrUnknown=%d", omitted, s.HdrUnknown)
						}
					}
					if s.UncountableTails > 0 {
						kt.tails++
					} else if sum := s.Emitted + s.LostStreams + s.OutOfOrder + s.Partial + s.AuthorityMismatch; sum != int64(len(rc.reqs)) {
						kt.identityBad++
						fail("accounted %d (emitted=%d lost=%d ooo=%d partial=%d authMismatch=%d), want %d", sum, s.Emitted, s.LostStreams, s.OutOfOrder, s.Partial, s.AuthorityMismatch, len(rc.reqs))
					}
				}
			}
		}
	}
	for kind := bodyProto; kind <= bodyJSON; kind++ {
		k := byKind[kind]
		t.Logf("%s: %d cases, %d orders, %d requests: emitted %d (%.1f%%), partial %d, lost %d, outOfOrder %d; chain breaks %d (hold breaks %d), anchors %d; records omitting headers %d (HdrUnknown %d); content violations %d, accounting violations %d, orders with an uncountable tail %d; anchor test: whole writes accepted %d/%d, cut writes accepted %d/%d; false anchors committed %d",
			kind, k.cases, k.orders, k.requests, k.emitted, 100*float64(k.emitted)/float64(max(1, k.requests)), k.partial, k.lost, k.ooo, k.breaks, k.holdBreaks, k.anchors, k.omitted, k.hdrUnknown, k.contentBad, k.identityBad, k.tails, k.wholeAccepted, k.wholeWrites, k.cutAccepted, k.cutWrites, k.falseAnchors)
		tl.orders += k.orders
		tl.contentBad += k.contentBad
		tl.identityBad += k.identityBad
		tl.tails += k.tails
		tl.holdBreaks += k.holdBreaks
		tl.cutAccepted += k.cutAccepted
		tl.falseAnchors += k.falseAnchors
	}
	anchorHook = nil
	t.Logf("total: %d orders, %d content violations, %d accounting violations, %d orders with an uncountable tail, %d hold breaks, %d cut writes accepted by the anchor test, %d false anchors committed", tl.orders, tl.contentBad, tl.identityBad, tl.tails, tl.holdBreaks, tl.cutAccepted, tl.falseAnchors)
}
