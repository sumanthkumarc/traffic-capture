package adapter

// Out-of-order event detection.
//
// ecapture's --perf-reorder sorts events by kernel timestamp only within a 10ms window.
// When the capture is CPU-throttled its single reader drains the per-CPU perf rings
// unevenly and dispatches events up to tens of milliseconds (seconds, at a very low
// cpu limit) out of timestamp order. Nothing is lost, but the adapter concatenates a
// connection's events in dispatch order, so:
//   - a write larger than ecaptureMaxChunk arrives as several same-TS chunks; if a
//     later write is dispatched between two of them, the frame (or HTTP/1.1 request)
//     being assembled would absorb the later write's bytes: right length, wrong bytes;
//   - the delayed chunk would then be parsed as if it started a frame, misaligning the
//     connection for good.
// With ecapture patch 0003 every event carries its write's TS, so admit can tell a
// write's next chunk (same TS, back to back) from a different write, and from a chunk
// of an earlier write arriving late. Whatever might have been spliced is dropped and
// counted (Stats.OutOfOrder for the events, Stats.LostStreams for the requests); events
// without a TS (unpatched ecapture, recorded fixtures) keep the old behaviour.
//
// Whether an event ends its write: ecapture's Last field says so exactly (see
// Chunk.LastOfWrite). Without it, an event shorter than ecaptureMaxChunk is its write's
// last and a full-size one is taken as possibly followed by more, so a write that ends
// exactly on a chunk boundary (e.g. grpc-go's 32KiB buffer flushes) cannot be told
// apart from a cut one and anything it leaves half-assembled is dropped.

import "bytes"

// Scope. This is the legacy ordering path: TS-bearing events WITHOUT the full patch 0004
// write sequence (Last, Seg and Prev), i.e. HTTP/1.1, and HTTP/2 from ecapture builds or
// recorded fixtures with TS only or TS and Last. An HTTP/2 connection whose events carry
// Last, Seg and Prev is handled by align.go's staged-anchor rule instead, which needs none
// of the inference below. (Everything only reachable with Prev or Seg -- the cut-frame
// tail skip, the Prev continuation rule and the Seg checks -- lives in align.go, not here.)
//
// Invariants of the state below (the connection's byte stream is c.buf plus everything
// parsed from it so far):
//   - lastTS/lastDone/lastFull describe the last *admitted* event: its write, whether it
//     ended the write (Chunk.LastOfWrite, else the chunk-size rule) and whether it was
//     full-size. Set only by an event appended to the stream (note); a dropped event
//     never changes them, except a re-fired duplicate, which takes over lastTS.
//   - c.buf, when non-empty, is the start of one frame (HTTP/2) or request (HTTP/1.1);
//     its continuation is accepted only from the next event of the write at lastTS, or,
//     after lastDone, from the next write that is not late and (HTTP/2) did not follow a
//     full-size event. Anything else arriving first drops c.buf (dropPartial, its request
//     tainted).
//   - open[ts] exists while write ts has had events admitted but not its last one; its
//     value is how many of that write's next bytes are the rest of an already dropped
//     (tainted) frame, or -1 if unknown. A later event of ts that is not the next one in
//     the stream is dropped through it.
//   - refireOpen/refireTS: the remaining events of a discarded duplicate, all dropped.
//   - dropRest: the remaining events of the write at lastTS, all dropped (its partial
//     frame went with it).
//   - c.taintNextFrame: c.buf holds less than a frame header whose request must not be
//     emitted; parseFrames taints the frame's stream once the header is complete.
// A late HTTP/2 write is parsed when c.buf is empty, assumed to start on a frame
// boundary (parseFrames' per-stream TS check and plausibleClientFrame guard it): that is
// the pre-patch-0004 behaviour, kept unchanged for these sources.

// orderState is one connection's view of event timestamps. The zero value means no
// TS-bearing event has been admitted yet.
type orderState struct {
	seen   bool
	lastTS uint64 // TS of the last admitted event
	// lastDone: the last admitted event ended its write (see Chunk.LastOfWrite), so
	// the next write's bytes legitimately continue c.buf. When false, more chunks of
	// the write at lastTS may still come.
	lastDone bool
	lastFull bool   // the last admitted event was ecaptureMaxChunk bytes
	maxTS    uint64 // highest TS admitted

	// open holds the TS of writes whose last admitted chunk did not end the write, so
	// more chunks of them may still come. A chunk with one of these TS that does not directly
	// follow its predecessor is a delayed chunk whose place in the stream has passed. The
	// value is how many of its next bytes are known to belong to a frame already dropped
	// and tainted (from dropPartial), or -1 if unknown.
	open map[uint64]int

	// evictedMax is the highest TS evicted from open (when it exceeded maxOpenWrites):
	// a late event at or below it may be a delayed chunk of such a write that can no
	// longer be recognised, so it is dropped rather than parsed as frame-aligned.
	evictedMax uint64

	// head is the first chunk of the write at lastTS, to recognise that write
	// reported again (see admit); refireTS/refireOpen: the remaining chunks of such a
	// duplicate, still to be discarded.
	head       []byte
	refireTS   uint64
	refireOpen bool

	// dropRest: the partly assembled frame/request of the write at lastTS was dropped
	// while more chunks of that write may follow; drop them too (they don't start on a
	// frame or request boundary) until its last chunk.
	dropRest bool

	// cur*: the event currently being parsed, for parseFrames's per-stream check (also
	// set by align.go for seq-mode connections).
	curTS   uint64
	curOK   bool
	curLate bool
}

// maxOpenWrites bounds orderState.open; the oldest entries go first.
const maxOpenWrites = 256

// admit decides whether an event (its write's ts, its payload data, and writeDone:
// whether it ends its write -- see Chunk.LastOfWrite) may be appended to c's byte
// stream; false means drop the event. Before admitting a different write while c.buf
// holds a partly assembled frame or request that cannot legitimately continue into it,
// admit drops that partial state and makes sure its request is never emitted. Requests
// dropped here are counted in Stats.OutOfOrder (see countDrop).
func (a *Adapter) admit(c *conn, ts uint64, data []byte, writeDone bool) (admitted bool, err error) {
	o := &c.ord
	n := len(data)
	o.curTS, o.curOK, o.curLate = ts, true, o.seen && ts < o.maxTS
	if !o.seen {
		o.seen = true
		o.head = append(o.head[:0], data...)
		o.note(ts, writeDone, n)
		return true, nil
	}
	if o.refireOpen && ts == o.refireTS {
		if writeDone {
			o.refireOpen = false
		}
		return false, nil
	}
	if ts == o.lastTS && o.dropRest {
		if writeDone {
			o.dropRest = false
			delete(o.open, ts)
		}
		return false, nil
	}
	if ts != o.lastTS {
		o.dropRest = false
		if tail, delayed := o.open[ts]; delayed {
			// A later chunk of an earlier write, separated from its previous chunk.
			if tail >= n {
				o.open[ts] = tail - n // entirely the rest of a frame already tainted
			} else {
				// It (also) holds bytes of frames nobody has tainted yet: we can't tell
				// which requests they belong to, so none in flight may be emitted.
				if err := a.taintInFlight(c, true); err != nil {
					return false, err
				}
				o.open[ts] = 0
			}
			if writeDone {
				delete(o.open, ts) // the write's last chunk
			}
			return false, nil
		}
		if o.curLate && ts <= o.evictedMax {
			// Possibly a delayed chunk of a write evicted from open: its bytes can't be
			// placed, and we can't tell which requests they belong to.
			if err := a.taintInFlight(c, true); err != nil {
				return false, err
			}
			return false, nil
		}
		// Whether this write's bytes may continue c.buf (a frame or request the last
		// write left half-assembled): only if that write is over and this one is not
		// late; nor, for HTTP/2, after a full-size chunk, which may have been cut (no
		// Last field) or overtaken by a later write.
		cont := o.lastDone && !o.curLate
		if c.proto == protoH2 && o.lastFull {
			cont = false
		}
		if c.proto == protoH2 && len(c.buf) > 0 && cont && bytes.Equal(data, o.head) {
			// The write at lastTS reported again: ecapture's entry uprobe fires a second
			// time, with a new TS, when the goroutine's stack grows and the hooked
			// function restarts. That write ended mid-frame, so its duplicate must not
			// be taken as the frame's continuation (the next write is). Discard the
			// duplicate and keep c.buf for the real continuation. Should this instead
			// have been a genuine write identical to the previous one, the requests in
			// flight would be assembled without it: none of them may be emitted.
			if err := a.taintForRefire(c); err != nil {
				return false, err
			}
			o.refireTS, o.refireOpen = ts, !writeDone
			o.lastTS = ts
			if ts > o.maxTS {
				o.maxTS = ts
			}
			return false, nil
		}
		if len(c.buf) > 0 && !cont {
			// c.buf is the start of a frame (HTTP/2) or request (HTTP/1.1) whose write
			// was cut at a chunk boundary (its next chunk is late or lost), or this event
			// is late and does not belong after those bytes: either way what follows is
			// not their continuation.
			tail, err := a.dropPartial(c, true)
			if err != nil {
				return false, err
			}
			if _, ok := o.open[o.lastTS]; ok {
				o.open[o.lastTS] = tail
			}
		}
		if o.curLate && c.proto == protoH1 {
			// HTTP/1.1 has no frames to re-sequence: a late write's bytes can't be placed
			// (e.g. a header write dispatched after its body write). If it starts a
			// request, that request is lost.
			if looksLikeH1Request(data) {
				a.countDrop(true)
			}
			return false, nil
		}
		// A late HTTP/2 write that starts on a frame boundary is processed: its frames
		// are whole, header blocks are decoded in stream-id order anyway, and
		// parseFrames checks each stream's DATA frames arrive in TS order.
	}
	if ts != o.lastTS {
		o.head = append(o.head[:0], data...)
	}
	o.note(ts, writeDone, n)
	return true, nil
}

// taintForRefire marks every request in flight on c as never to be emitted (counted
// lost) after a write reported again: all of c.streams, and the stream of the frame
// half-assembled in c.buf even if it has none yet (its HEADERS frame is the one being
// assembled). When c.buf holds less than a frame header, that stream can't be named
// yet: c.taintNextFrame makes parseFrames taint it once the header is complete.
func (a *Adapter) taintForRefire(c *conn) error {
	for _, s := range c.streams {
		s.taint(false)
	}
	if len(c.buf) == 0 {
		return nil
	}
	if len(c.buf) < 9 {
		c.taintNextFrame = true
		return nil
	}
	sid := (uint32(c.buf[5])<<24 | uint32(c.buf[6])<<16 | uint32(c.buf[7])<<8 | uint32(c.buf[8])) & 0x7fffffff
	return a.taintFrameStream(c, c.buf[3], sid)
}

// taintFrameStream taints the stream a HEADERS, CONTINUATION or DATA frame for sid
// belongs to, creating a tainted placeholder (as dropPartial does) if it has no entry
// yet, so the frame's request can never be emitted.
func (a *Adapter) taintFrameStream(c *conn, typ byte, sid uint32) error {
	if sid == 0 || (typ != 0x0 && typ != 0x1 && typ != 0x9) {
		return nil
	}
	if s := c.streams[sid]; s != nil {
		s.taint(false)
		return nil
	}
	if c.nextSid != 0 && sid < c.nextSid {
		return nil // already decoded and gone: its frames are dropped as stale
	}
	s := &stream{started: a.now()}
	s.taint(false)
	c.streams[sid] = s
	return a.enforceStreamCap(c)
}

func (o *orderState) note(ts uint64, writeDone bool, n int) {
	o.lastTS, o.lastDone, o.lastFull = ts, writeDone, n == ecaptureMaxChunk
	if ts > o.maxTS {
		o.maxTS = ts
	}
	if writeDone {
		delete(o.open, ts)
		return
	}
	if o.open == nil {
		o.open = map[uint64]int{}
	}
	if _, ok := o.open[ts]; !ok {
		o.open[ts] = -1
	}
	for len(o.open) > maxOpenWrites {
		oldest, first := uint64(0), true
		for k := range o.open {
			if first || k < oldest {
				oldest, first = k, false
			}
		}
		delete(o.open, oldest)
		if oldest > o.evictedMax {
			o.evictedMax = oldest
		}
	}
}

// dropPartial discards c.buf (the start of a frame or request whose continuation is
// not coming in order) and taints whatever it belonged to so it is never emitted (ooo:
// the reason is out-of-order data, see countDrop). It returns how many more bytes that
// frame needed (its tail, still to arrive in delayed chunks), or -1 if unknown.
func (a *Adapter) dropPartial(c *conn, ooo bool) (int, error) {
	buf := c.buf
	c.buf = nil
	c.taintNextFrame = false // that frame is gone; its stream is tainted below
	switch c.proto {
	case protoH1:
		c.lastH1Chunk = nil
		if looksLikeH1Request(buf) {
			a.countDrop(ooo)
		}
		return -1, nil
	case protoH2:
		if len(buf) < 9 {
			for _, s := range c.streams { // can't tell whose frame this was
				s.taint(ooo)
			}
			return -1, nil
		}
		length := int(buf[0])<<16 | int(buf[1])<<8 | int(buf[2])
		typ := buf[3]
		sid := (uint32(buf[5])<<24 | uint32(buf[6])<<16 | uint32(buf[7])<<8 | uint32(buf[8])) & 0x7fffffff
		tail := 9 + length - len(buf)
		switch typ {
		case 0x0, 0x1, 0x9: // DATA, HEADERS, CONTINUATION: part of a request
			s := c.streams[sid]
			if s == nil && typ == 0x0 && c.nextSid != 0 && sid >= c.nextSid {
				// DATA ahead of its HEADERS: keep a tainted placeholder so the request's
				// later frames can't complete it without this one.
				s = &stream{started: a.now()}
				c.streams[sid] = s
				if err := a.enforceStreamCap(c); err != nil {
					return tail, err
				}
			}
			if s == nil {
				// A lost header block leaves the stream undecodable: skipGap counts it
				// and restarts the HPACK decoder when it gets to that stream id.
				break
			}
			s.taint(ooo)
			if typ == 0x0 && buf[4]&0x1 != 0 {
				// The dropped frame ended the stream: finish it now, as a drop (render
				// counts it), so it doesn't wait forever for an END_STREAM that's gone.
				// Undecoded streams still get their header block decoded in turn.
				s.ended = true
				if s.decoded {
					if err := a.emit(c, sid); err != nil {
						return tail, err
					}
				}
			}
		}
		return tail, nil
	}
	return -1, nil
}

// taintInFlight marks every not-yet-emitted request on c as never to be emitted (ooo:
// see countDrop), and drops any partly assembled frame or request (and the rest of its
// write).
func (a *Adapter) taintInFlight(c *conn, ooo bool) error {
	for _, s := range c.streams {
		s.taint(ooo)
	}
	if len(c.buf) == 0 {
		return nil
	}
	if c.ord.seen && !c.ord.lastDone {
		c.ord.dropRest = true
	}
	_, err := a.dropPartial(c, ooo)
	return err
}

// taintAllConns handles ecapture's "Perf buffer full, samples lost" warning: samples
// are lost per CPU ring, not per connection, so any request in flight on any
// connection may be missing bytes. A lost header block surfaces later as a stream id
// skipGap gives up on, which restarts that connection's HPACK decoder.
//
// Seq-mode connections (align.go) are left alone: a lost event there is a Seg gap or a
// broken Prev link, which the next event on the connection reveals before any byte
// after the loss is parsed (chain break); dropping c.buf here would instead let the
// chain continue misaligned. A registered decoder's connection is told to Resync.
func (a *Adapter) taintAllConns() error {
	for _, c := range a.conns {
		if c.al.on {
			continue
		}
		if c.proto == protoExt {
			a.extResync(c) // the decoder drops what is in flight
			continue
		}
		if err := a.taintInFlight(c, false); err != nil {
			return err
		}
	}
	return nil
}

// countDrop counts one request that is dropped instead of emitted because some of its
// bytes are missing: in Stats.OutOfOrder when it's because ecapture delivered them out
// of order (ooo), otherwise in Stats.LostStreams. Each request is counted once, so
// Emitted + Partial + AuthorityMismatch + LostStreams + OutOfOrder accounts for every
// request the client sent on a captured connection.
func (a *Adapter) countDrop(ooo bool) {
	if ooo {
		a.addStat(func(s *Stats) { s.OutOfOrder++ })
	} else {
		a.addStat(func(s *Stats) { s.LostStreams++ })
	}
}

// finishConn counts every request still in flight on c that will never be emitted
// because the connection is going away (capture stopped, or idle eviction): streams
// still assembling or waiting for their header block's turn (by their drop reason),
// client stream ids up to the highest one seen that never showed up at all (lost), and
// a part-received HTTP/1.1 request (lost).
func (a *Adapter) finishConn(c *conn) {
	switch c.proto {
	case protoH1:
		if looksLikeH1Request(c.buf) {
			a.countDrop(false)
		}
	case protoH2:
		for _, s := range c.streams {
			a.countDrop(s.truncated && s.ooo)
		}
		if c.nextSid != 0 && c.maxSid >= c.nextSid && c.maxSid-c.nextSid < 1<<17 {
			for sid := c.nextSid; sid <= c.maxSid; sid += 2 {
				if c.streams[sid] == nil {
					a.countDrop(false) // never seen: its header block was lost
				}
			}
		}
		c.streams = map[uint32]*stream{}
		if c.al.on && c.al.dropTS > c.al.hdrTS {
			a.addStat(func(s *Stats) { s.UncountableTails++ })
		}
	}
	a.heldTotal -= c.al.heldN // nothing is held after drainHeld; kept exact regardless
	c.al.held, c.al.heldN = nil, 0
	c.buf = nil
}
