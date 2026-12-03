package adapter

import (
	"bytes"
	"encoding/binary"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/sumanthkumarc/traffic-capture/internal/h2"
)

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// stream holds per-HTTP/2-stream reassembly state within one connection.
type stream struct {
	headers    []hpack.HeaderField
	block      []byte // header block being assembled (HEADERS + CONTINUATION)
	rawBlock   []byte // complete header block waiting for its turn to be decoded
	hdrDone    bool
	noBlock    bool // seq mode: its header block's remaining frames were dropped (see chainBreak)
	decoded    bool
	ended      bool // END_STREAM seen
	reset      bool
	truncated  bool // never emitted: touched by a truncated event, or missing/misordered bytes
	ooo        bool // why truncated: out-of-order data (counted in OutOfOrder, not LostStreams)
	body       []byte
	lastData   []byte
	lastTS     uint64 // TS of the latest event that carried a DATA frame for this stream
	dataWrites int    // distinct writes (TS values) the stream's DATA frames came from
	started    time.Time
}

// conn holds per-connection reassembly state, keyed by the connection's Chunk.Conn
// (the ecapture event uuid, for ecapture-sourced chunks). buf and lastSeen are shared
// by both protocols (filled by chunk.go's HandleChunk before dispatch); the rest
// (nextSid, synced, dec, streams) is HTTP/2-specific and only ever touched once proto
// == protoH2 (see adapter.go's detectProto and parseH1 in h1conn.go, which needs no
// state of its own beyond buf: it is re-derived from the buffered bytes on every
// call).
type conn struct {
	id       string // the Chunk.Conn key this connection is stored under
	buf      []byte
	proto    protoKind // protoUnknown until detectProto decides; decided at most once
	nextSid  uint32    // next stream whose header block may be decoded; 0 until anchored
	synced   bool
	dec      *h2.Decoder
	streams  map[uint32]*stream
	lastSeen time.Time // updated on every event for this connection; drives idle eviction

	// lastH1Chunk is the previous event's raw captured bytes, once proto == protoH1.
	// ecapture re-fires the write uprobe exactly like it does for HTTP/2 (see the
	// comment in parseFrames); HTTP/2 catches that at the per-stream DATA-frame level,
	// but HTTP/1.1 has no frame boundary to compare at, so adapter.go's dispatch
	// compares whole events here instead before ever appending to buf.
	lastH1Chunk []byte

	ord orderState // event timestamps seen on this connection (see order.go)

	// taintNextFrame: the frame whose start c.buf holds (less than its 9-byte header)
	// belongs to a request that must not be emitted (see taintForRefire); its stream
	// is tainted as soon as the header is complete.
	taintNextFrame bool
	maxSid         uint32 // highest client stream id seen in a HEADERS or DATA frame
	al             alignState

	// ext is the registered Decoder's state once proto == protoExt (decoder.go); while
	// proto is protoUnknown, ext.sniffN counts chunks buffered in buf for a SniffMore.
	ext extState
}

// taint marks s as never to be emitted; ooo records that the reason is out-of-order
// data. The first reason sticks, so a request is counted once.
func (s *stream) taint(ooo bool) {
	if !s.truncated {
		s.truncated, s.ooo = true, ooo
	}
}

func newConn(now time.Time) *conn {
	return &conn{dec: h2.NewDecoder(), streams: map[uint32]*stream{}, lastSeen: now}
}

// maxPendingBlocks: skipGap gives up on a missing header block once this many later
// ones are waiting.
const maxPendingBlocks = 64

// maxStreamsPerConn bounds per-connection memory: ecapture events carry no close
// signal, and streams can be orphaned (DATA-only streams, a lost END_STREAM), so
// without a cap c.streams would grow forever on a long-lived or misbehaving
// connection.
const maxStreamsPerConn = 1024

// enforceStreamCap drops the lowest-sid streams (they're the least likely to still be
// useful: real HTTP/2 clients open streams with increasing ids) until c.streams is
// back within maxStreamsPerConn, counting each lost request in Stats.LostStreams: a
// decoded stream when it is evicted, an undecoded one when c.nextSid moves past its id
// (here, or later in skipGap), so it is counted exactly once.
//
// Evicting the stream at or before c.nextSid that was never decoded would otherwise
// stall drain forever: it only advances by decoding c.streams[c.nextSid], or via
// skipGap once 64 other blocks pile up, and once that slot is simply gone neither can
// happen. Treated exactly like skipGap's own outcome when it gives up on a gap
// (Stats.HdrGaps++, jump c.nextSid past the hole), then drain is called so whatever is
// now decodable proceeds.
func (a *Adapter) enforceStreamCap(c *conn) error {
	for len(c.streams) > maxStreamsPerConn {
		lowest, found := uint32(0), false
		for sid := range c.streams {
			if !found || sid < lowest {
				lowest, found = sid, true
			}
		}
		if !found {
			return nil
		}
		evicted := c.streams[lowest]
		delete(c.streams, lowest)
		if evicted.decoded {
			a.countDrop(evicted.truncated && evicted.ooo)
		}

		if lowest <= c.nextSid && !evicted.decoded {
			a.addStat(func(st *Stats) { st.HdrGaps++ })
			from := c.nextSid
			if lowest < from {
				from = lowest
			}
			advanceNextSidPast(c, lowest, func(uint32, *stream) bool { return true })
			a.skipped(c, from, c.nextSid)
			if err := a.drain(c); err != nil {
				return err
			}
		}
	}
	return nil
}

// advanceNextSidPast sets c.nextSid to the lowest remaining stream id greater than
// after that satisfies candidate, or to after+2 if none remain. Shared by skipGap
// (gives up once 64 later blocks are waiting) and enforceStreamCap (evicted the stream
// drain was waiting on), so the "where do we resume" logic exists in one place.
func advanceNextSidPast(c *conn, after uint32, candidate func(sid uint32, s *stream) bool) {
	next, found := uint32(0), false
	for sid, s := range c.streams {
		if sid > after && candidate(sid, s) && (!found || sid < next) {
			next, found = sid, true
		}
	}
	if !found {
		next = after + 2
	}
	c.nextSid = next
}

// parseFrames consumes as many complete HTTP/2 frames as are available in c.buf.
// It is a hand-written frame loop rather than http2.Framer because the input is a
// passive capture that may start mid-stream, have holes, or arrive out of order; see
// the package comment of internal/h2 for the full reasoning.
// truncated marks every stream touched by a frame parsed in this call as truncated:
// the ecapture event that produced the new bytes declared more data than it captured,
// so any frame decoded from this call may be built on an incomplete body or header
// block.
func (a *Adapter) parseFrames(c *conn, truncated bool) error {
	if !c.synced {
		if bytes.HasPrefix(c.buf, []byte(h2Preface)) {
			c.buf = c.buf[len(h2Preface):]
		}
		c.synced = true
	}
	for len(c.buf) >= 9 {
		length := uint32(c.buf[0])<<16 | uint32(c.buf[1])<<8 | uint32(c.buf[2])
		typ, flags := c.buf[3], c.buf[4]
		sid := binary.BigEndian.Uint32(c.buf[5:9]) & 0x7fffffff
		if !plausibleClientFrame(c, length, typ, flags, c.buf[5]&0x80 != 0, sid) {
			// Not on a frame boundary (attached mid-frame, or a write whose start isn't
			// a frame start); drop and wait for the next write.
			a.addStat(func(s *Stats) { s.ResyncDrops++ })
			if c.al.on {
				// Seq mode: the chain was not what it seemed; drop the rest of this write
				// and re-align (align.go). c.buf's first 9 bytes were just rejected as a
				// frame header, so chainBreak must not read a stream id out of them.
				c.buf = nil
				return a.chainBreak(c, c.al.lastTS, false)
			}
			c.buf = nil
			c.taintNextFrame = false
			// The parse position was wrong: the bytes just dropped, and any parsed
			// before them at the wrong offset, may have belonged to any request in
			// flight, so none of them is trustworthy. With TS this is misordered data
			// (counted in OutOfOrder); without TS (legacy gor dumps via tcap-decode
			// --from raw, whose byte stream can have holes nothing reports) it is
			// missing data (counted in LostStreams). A request whose
			// END_STREAM was parsed before the bad bytes were reached was already
			// emitted; see the README's "Known limits".
			for _, s := range c.streams {
				s.taint(c.ord.curOK)
			}
			if c.ord.curOK && !c.ord.lastDone {
				// TS-bearing: the rest of this write does not start on a frame
				// boundary either; drop it.
				c.ord.dropRest = true
			}
			return nil
		}
		if c.taintNextFrame {
			c.taintNextFrame = false
			if err := a.taintFrameStream(c, typ, sid); err != nil {
				return err
			}
		}
		if uint32(len(c.buf)) < 9+length {
			return nil
		}
		payload := c.buf[9 : 9+length]
		c.buf = c.buf[9+length:]
		a.addStat(func(s *Stats) { s.Frames++ })
		// (Seq mode: not from DATA of a stream never opened, see the DATA case.)
		if (typ == 0x1 || (typ == 0x0 && (!c.al.on || c.streams[sid] != nil))) && sid > c.maxSid {
			c.maxSid = sid
		}
		if c.al.on && (typ == 0x0 || typ == 0x1 || typ == 0x9) {
			c.al.noteFrameSid(sid, typ, flags)
		}

		// ecapture reports some Writes twice (the entry uprobe re-fires when the goroutine's
		// stack grows and the function restarts) and does not preserve write order across
		// threads. Header blocks are therefore decoded strictly in stream-id order: a client
		// opens streams with increasing odd ids, so that is the order the HPACK encoder used.
		switch typ {
		case 0x1: // HEADERS
			if c.nextSid == 0 {
				c.nextSid = sid // anchor at the first header block seen after attach
				c.al.firstSid = sid
			}
			s := c.streams[sid]
			if (sid < c.nextSid && (s == nil || s.decoded)) || (s != nil && (s.hdrDone || s.block != nil || s.noBlock)) {
				a.addStat(func(st *Stats) { st.DupFrames++ }) // duplicate, or a stream that started before attach
				continue
			}
			if c.al.on {
				if sid > c.nextSid {
					// Seq mode: on an unbroken chain header blocks arrive in stream-id
					// order, so the ones before this were lost (align.go).
					a.seqSkipTo(c, sid)
				}
				c.al.hdrTS = max(c.al.hdrTS, c.ord.curTS) // for UncountableTails
			}
			if s == nil {
				s = &stream{started: a.now()}
				c.streams[sid] = s
				if err := a.enforceStreamCap(c); err != nil {
					return err
				}
			}
			if truncated {
				s.truncated = true
			}
			s.block = append(s.block, stripHeadersPadding(payload, flags)...)
			if flags&0x1 != 0 {
				s.ended = true
			}
			if flags&0x4 != 0 {
				s.rawBlock, s.block, s.hdrDone = s.block, nil, true
			}
			if err := a.drain(c); err != nil {
				return err
			}
		case 0x9: // CONTINUATION
			s := c.streams[sid]
			if s == nil || s.block == nil {
				a.addStat(func(st *Stats) { st.DupFrames++ })
				continue
			}
			if truncated {
				s.truncated = true
			}
			s.block = append(s.block, payload...)
			if flags&0x4 != 0 {
				s.rawBlock, s.block, s.hdrDone = s.block, nil, true
			}
			if err := a.drain(c); err != nil {
				return err
			}
		case 0x0: // DATA
			s := c.streams[sid]
			if s == nil {
				if c.nextSid == 0 || sid < c.nextSid {
					continue // stream started before attach, or already emitted
				}
				if c.al.on {
					// Seq mode: HEADERS precede DATA on an unbroken chain, so this
					// stream's header block was lost; its request is counted when a
					// later HEADERS skips its id (align.go). Nothing of it is kept.
					continue
				}
				s = &stream{started: a.now()} // DATA captured ahead of its HEADERS
				c.streams[sid] = s
				if err := a.enforceStreamCap(c); err != nil {
					return err
				}
			}
			if truncated {
				s.truncated = true
			}
			// A re-fired write repeats DATA frames; seq mode recognises re-fires per
			// write (align.go), where an identical DATA frame is genuine.
			if !c.al.on && len(payload) > 0 && bytes.Equal(payload, s.lastData) {
				a.addStat(func(st *Stats) { st.DupFrames++ })
				continue
			}
			s.lastData = payload
			if c.ord.curOK {
				if s.dataWrites == 0 || c.ord.curTS != s.lastTS {
					s.dataWrites++
				}
				if c.ord.curTS < s.lastTS {
					// An earlier DATA frame of this stream dispatched after a later one:
					// appending it would put the body out of order.
					s.taint(true)
				} else {
					s.lastTS = c.ord.curTS
				}
			}
			if flags&0x8 != 0 && len(payload) > 0 {
				pad := int(payload[0])
				if 1+pad <= len(payload) {
					payload = payload[1 : len(payload)-pad]
				}
			}
			s.body = append(s.body, payload...)
			if flags&0x1 != 0 {
				s.ended = true
				if s.decoded {
					if err := a.emit(c, sid); err != nil {
						return err
					}
				}
			}
		case 0x3: // RST_STREAM
			if s := c.streams[sid]; s != nil {
				s.reset = true
				if s.decoded {
					delete(c.streams, sid)
				}
			}
		}
	}
	return nil
}

// maxSidJump bounds how far above the highest client stream id seen a new HEADERS or
// DATA frame's stream id may be. A client opens streams in order, one id at a time;
// this generously covers streams opened by writes still in flight.
const maxSidJump = 2 * maxStreamsPerConn

// plausibleClientFrame reports whether a 9-byte frame header could have been sent by
// an HTTP/2 client per RFC 9113: a frame type a client sends (not PUSH_PROMISE), the
// reserved bit clear, the fixed lengths and stream-id rules of each control frame, and
// for stream frames an odd (client-initiated) id not far beyond any seen yet. A header
// that fails is not on a frame boundary. None of these reject a valid client frame;
// frame length is only bounded by the protocol maximum, since peers may raise
// SETTINGS_MAX_FRAME_SIZE (recorded Go client traffic has 100KB DATA frames).
func plausibleClientFrame(c *conn, length uint32, typ, flags byte, reserved bool, sid uint32) bool {
	if reserved || length > 1<<24-1 {
		return false
	}
	// The bound needs a stream id seen, unless the connection's start was seen (seq mode,
	// align.go): its client streams then count from 1.
	bounded := c.maxSid != 0 || c.al.startKnown
	streamOK := sid != 0 && sid%2 == 1 && (!bounded || sid <= c.maxSid+maxSidJump)
	switch typ {
	case 0x0, 0x1, 0x9: // DATA, HEADERS, CONTINUATION
		return streamOK
	case 0x2: // PRIORITY
		return length == 5 && sid != 0
	case 0x3: // RST_STREAM
		return length == 4 && streamOK
	case 0x4: // SETTINGS
		return sid == 0 && length%6 == 0 && (flags&0x1 == 0 || length == 0)
	case 0x6: // PING
		return sid == 0 && length == 8
	case 0x7: // GOAWAY
		return sid == 0 && length >= 8
	case 0x8: // WINDOW_UPDATE
		return length == 4
	}
	return false // PUSH_PROMISE (server only) or an unknown type
}

// drain decodes complete header blocks in stream-id order and emits finished requests.
func (a *Adapter) drain(c *conn) error {
	for {
		s := c.streams[c.nextSid]
		if s == nil || !s.hdrDone {
			if !a.skipGap(c) {
				return nil
			}
			continue
		}
		hf, err := c.dec.Decode(s.rawBlock)
		if err != nil {
			// A block that fails to decode yields only some of its fields, and the
			// decoder's table is now missing whatever the rest of the block inserted:
			// never emit this request, and start the decoder over (as after a skipped
			// block) so later references can't resolve to the wrong entries.
			a.addStat(func(st *Stats) { st.HpackErrs++ })
			s.taint(false)
			c.dec = h2.NewDecoder()
		}
		s.headers, s.rawBlock, s.decoded = hf, nil, true
		sid := c.nextSid
		c.nextSid += 2
		if s.reset {
			delete(c.streams, sid)
		} else if s.ended {
			if err := a.emit(c, sid); err != nil {
				return err
			}
		}
	}
}

// skipGap gives up on a missing header block once too many later ones are waiting.
// The HPACK table may then be misaligned for a while (counted in Stats.HdrGaps).
func (a *Adapter) skipGap(c *conn) bool {
	pending := 0
	for sid, s := range c.streams {
		if s.hdrDone && !s.decoded && sid > c.nextSid {
			pending++
		}
	}
	if pending < maxPendingBlocks {
		return false
	}
	a.addStat(func(st *Stats) { st.HdrGaps++ })
	from := c.nextSid
	advanceNextSidPast(c, c.nextSid, func(_ uint32, s *stream) bool { return s.hdrDone && !s.decoded })
	for sid, s := range c.streams {
		if sid < c.nextSid && !s.decoded {
			delete(c.streams, sid)
		}
	}
	a.skipped(c, from, c.nextSid)
	return true
}

// skipped is called whenever c.nextSid jumps over client streams [from, to) without
// decoding their header blocks (skipGap giving up, or a cap eviction of the stream
// drain was waiting on). Every header block that is lost -- never captured, dropped by
// order.go as part of a spliced frame, or arriving too late -- ends up here, at the
// point in stream-id (= HPACK encoding) order where it would have been decoded.
//
//   - Those streams are counted as lost: whether or not any of their frames were seen,
//     none of them can be emitted any more.
//   - The connection's HPACK decoder starts over. The skipped blocks' dynamic-table
//     inserts are missing, so every later index into the old table would resolve to the
//     wrong entry. A fresh decoder is back in the mid-attach state: references it can't
//     resolve decode as unknown (a request without a known :method/:path is Partial),
//     and the table rebuilds from the client's new literal-with-indexing fields.
func (a *Adapter) skipped(c *conn, from, to uint32) {
	if to > from {
		n := int64((to - from + 1) / 2)
		a.addStat(func(st *Stats) { st.LostStreams += n })
	}
	c.dec = h2.NewDecoder()
}

func stripHeadersPadding(p []byte, flags byte) []byte {
	pad := 0
	if flags&0x8 != 0 && len(p) > 0 {
		pad = int(p[0])
		p = p[1:]
	}
	if flags&0x20 != 0 && len(p) >= 5 {
		p = p[5:]
	}
	if pad <= len(p) {
		p = p[:len(p)-pad]
	}
	return p
}
