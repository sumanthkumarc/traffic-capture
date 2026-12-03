package adapter

// Staged-anchor alignment, with a reorder buffer in front of it, for
// HTTP/2 connections whose events carry ecapture patch 0004's write-sequence fields. It
// replaces, for those connections only, the dispatch-order heuristics of order.go: events
// without Last/Seg/Prev (the plain source, HTTP/1.1, TS-only or Last-only ecapture builds
// and fixtures) still go through admit.
//
// What ecapture tells us. Every event is one chunk (<= ecaptureMaxChunk bytes) of one
// hooked crypto/tls write: TS identifies the write, Seg is the chunk's index in it, Last
// marks its final chunk, and Prev is the TS of the previous hooked write on the same
// tls.Conn (0 for its first, or if ecapture lost track). The probe is on writeRecordLocked,
// under the connection's write lock, so the Prev links form one chain that is exactly the
// order of the client's bytes on the wire, and TS (bpf_ktime_get_ns at the probe) strictly
// increases along it. Under CPU pressure events are dispatched out of that order, a few are
// lost, and ecapture sometimes reports one write twice (a re-fire: new TS, Prev = the
// original).
//
// The rule. A connection is ALIGNED or UNALIGNED; in both, writes not yet decided wait in
// its reorder buffer (al.held: chunks copied, in Seg order from Seg 0). settle runs after
// every chunk and lets the buffer act until it can't.
//   - ALIGNED: the write at lastTS and everything before it on the chain back to the last
//     anchor has been parsed as one byte stream (c.buf holds the start of at most one
//     frame). A chunk is parsed iff it is the next Seg of the write at lastTS, before that
//     write's Last chunk; or Seg 0 of the write whose Prev is lastTS, after lastTS's Last
//     chunk (with no re-fire candidate pending). Seg 0 of a write that may still belong
//     further down the chain -- its Prev is the write at lastTS (or the re-fire candidate)
//     not fully received yet, or a write not seen at all -- is held instead, with its later
//     chunks. When its Prev is lastTS, fully received (and no re-fire candidate is
//     pending), settle releases it: its chunks go through this same rule, Seg 0 first,
//     exactly as if they had arrived in order, and the writes after it follow the same
//     way (so c.ord.curTS increases along the chain). A write not seen yet whose TS is
//     below lastTS is wire-earlier than everything parsed since the anchor (TS increases
//     along the chain): it is dropped (WriteDrops) without a chain break.
//     Anything else -- a Prev that was dropped or is not the chain's end, Prev 0 without
//     the preface, a write first seen by a later Seg, a missing or out-of-order Seg or a
//     chunk past its write's Last (also of a held write), a truncated chunk, a frame
//     header no client sends met while parsing (resync), a re-fire that can't be
//     classified -- breaks the chain
//     (chainBreak): the offending write is dropped (all its chunks; WriteDrops), every
//     request in flight is tainted (never emitted, counted once), c.buf (a half-assembled
//     frame) is discarded, and the connection becomes UNALIGNED.
//   - Hold bounds (Config: MaxHeldWrites and MaxHeldBytes per connection, MaxHeldBytesTotal
//     across the adapter, HoldTimeout from a held write's first chunk's arrival by the
//     adapter clock, checked on every chunk of the connection and, for all connections, at
//     most every HoldTimeout/8 of events). Holding a chunk that would exceed a bound, or a
//     held write past its timeout while nothing can be released, breaks the chain at the
//     hold point (holdBreak): requests in flight tainted as OutOfOrder, the write at lastTS
//     dropped if not fully received (and a re-fire candidate being received), UNALIGNED;
//     the held writes stay held for the UNALIGNED rule, and a chunk that exceeded a bound
//     is then handled again by whatever rule now applies. Nothing held is ever parsed as a
//     continuation of the broken chain.
//   - UNALIGNED: nothing is parsed except from an anchor. Seg 0 of every write is held (a
//     write first seen by a later Seg, or a truncated one, is dropped), and the oldest held
//     write (smallest TS) is decided (decideHeld), again and again until one must wait:
//       - not complete: wait;
//       - its Prev not seen (and not 0): wait -- the predecessor may still arrive, and then
//         the chain places this write without an anchor;
//       - a copy of a write parsed (al.recent: same Prev, length and SHA-256): dropped,
//         never parsed twice;
//       - not, from offset 0, exactly a run of frames whose headers pass
//         plausibleClientFrame (anchorable; the client preface may come first while the
//         connection has parsed nothing): dropped;
//       - otherwise an anchor candidate W. With its direct successor W' (Prev == W) held
//         and complete, the sandbox walks W then W' from W's offset 0 (pairPlausible: only
//         plausible frame headers, at least one of them starting in W', which may end
//         mid-frame). Pass: W is committed -- parsed from offset 0, ALIGNED, lastTS = W --
//         and settle then releases W' and what follows on the chain. Fail: W is dropped and
//         W' becomes the next candidate on its own. No complete W': wait.
//     When the oldest held write has timed out, its predecessor is no longer waited for;
//     incomplete, it is dropped; an anchor candidate with no complete successor is dropped
//     only if a younger write is held (so the oldest-first decision goes on), and
//     otherwise keeps waiting for its successor, however long (a quiet connection's next
//     request may come any time later; the hold caps and Finish bound the wait). Forced
//     -- holding over a bound, which first decides the oldest held write this way, or
//     Finish -- it is decided now, dropped if it would still wait (with nothing of the
//     connection held, a write arriving over a bound is dropped).
//     anchorable, pairPlausible and walkFrames only read (c.maxSid, c.synced,
//     c.al.startKnown); held bytes are read by nothing else.
//   - A connection whose first event is Seg 0 of a write with Prev 0 that starts with the
//     client preface (its first hooked write) starts ALIGNED there; so does an UNALIGNED
//     connection that has parsed nothing when that write arrives. Arriving after anything
//     was parsed, that write is wire-earlier than all of it: it is dropped without a chain
//     break (connStart counts the streams before the first block decoded).
//   - Finish, and the idle sweep, decide every held write now (forced, drainHeld), before
//     finishConn.
//   - The same event delivered again (same TS and Seg) is dropped without effect. A
//     re-fire D of the write W at lastTS (D's Prev is W, D's bytes are W's) is never
//     parsed. If W started and ended on a frame boundary, a genuine identical write would
//     have been whole frames on W's streams too: D is discarded, the requests W carried
//     only non-final DATA frames for are tainted, and the chain continues through D.
//     Otherwise where any later frame starts depends on what D was: chain break.
//
// Stream ids and HPACK (h2conn.go). Header blocks are decoded in stream-id order, the
// order the client's HPACK encoder produced them and, on an unbroken chain, the order
// they arrive in. So when a committed HEADERS frame opens sid S above c.nextSid, the
// blocks for [nextSid, S) were lost in dropped writes: seqSkipTo counts those requests
// lost and restarts the decoder right there, where the lost blocks sat in encoding order
// (later references to their table entries decode as unknown: Partial or HdrUnknown,
// never a wrong field). If no block was lost (S == nextSid) the table is still exact and
// is kept: a chain break alone does not restart the decoder. DATA for a stream whose
// HEADERS was never seen (sid >= nextSid, not in c.streams) is ignored: no stream, no
// maxSid change (on an unbroken chain HEADERS precede DATA, so that header block was lost
// and the request is counted when a later HEADERS skips its id). maxSid only changes, and
// nextSid only moves past a stream id, while parsing committed (ALIGNED) bytes; holding,
// releasing a write before it is parsed, and the sandbox change neither (nextSid is set
// to 1, before anything is decoded, when the connection's start is seen).
// plausibleClientFrame's sid bound changes there too, and in one other place: connStart,
// on a never-parsed Prev-0 preface write, sets startKnown, which applies the bound even
// while maxSid is 0. That only tightens the check (fewer headers pass), the safe
// direction for the sandbox and for parsing.
//
// Accounting (emitted + lost + outOfOrder + partial == requests). Every request a drop
// touches is counted exactly once, in an existing bucket:
//   | what is dropped                                   | bucket                         |
//   |---------------------------------------------------|--------------------------------|
//   | in flight at a hold break (bound, timeout,        | OutOfOrder                     |
//   | Finish), or at a chain break by a write that      |                                |
//   | can't be placed after the chain's end (its Prev   |                                |
//   | dropped or not the end, Prev 0 without preface,   |                                |
//   | first seen by a later Seg), or by an event        |                                |
//   | without Last/Seg/Prev (only with RequireTS off)   |                                |
//   | in flight at a chain break by a Seg gap or        | LostStreams                    |
//   | truncation (also in a held write), a resync, an   |                                |
//   | unclassifiable re-fire                            |                                |
//   | the stream of a frame half in c.buf at a break,   | LostStreams (a placeholder; a  |
//   | if it had no state yet (none after a resync,      | stream in flight keeps the     |
//   | whose rejected bytes name no stream)              | break's bucket)                |
//   | non-final-DATA streams of a discarded re-fire     | LostStreams                    |
//   | a header block in a dropped write (a chain break, | LostStreams, when a committed  |
//   | anchor reject, a held write decided by drop,      | HEADERS skips its sid          |
//   | timeout, bound or Finish)                         | (seqSkipTo) or at finishConn   |
//   |                                                   | (sids up to maxSid)            |
//   | ... in a write after the last HEADERS committed   | none: UncountableTails         |
//   | streams before the first block decoded, on a      | LostStreams (connStart)        |
//   | connection whose first write arrived later        |                                |
//   | the late connection-start write itself, a copy of | WriteDrops only (it carries    |
//   | a parsed write                                    | nothing uncounted)             |
//   | a write with TS below lastTS arriving ALIGNED     | no break; WriteDrops; a header |
//   | (wire-earlier than the chain since the anchor)    | block in it as in the dropped- |
//   |                                                   | write rows above               |
// Counted when the stream ends (render), is skipped (seqSkipTo) or the connection is
// finished (finishConn). UncountableTails: a connection on which a write was dropped
// (other than the last row's) with a TS above that of the write carrying the last
// HEADERS committed. Since TS increases along the chain, every other dropped write lies
// before that HEADERS on the wire, so its header blocks have smaller stream ids and are
// counted (seqSkipTo, connStart, finishConn); a header block after it leaves no stream id
// behind.
// The flag can over-report (the write may have held only body data, counted already); the
// identity holds whenever it is 0 (except for requests before a mid-stream attach, which
// are outside it by design).
//
// Invariant (ALIGNED): c.buf followed by the bytes still to be parsed is exactly the
// client's byte stream from a frame boundary on, with the boundary len(c.buf) bytes back.
// Proof sketch, by induction over parsed chunks:
//   - Base: a committed anchor starts at a frame boundary (the anchor premise, below)
//     and, covered exactly, ends at one (c.buf empty after it); a connection-start write
//     starts at offset 0 of the stream.
//   - Step: a chunk is parsed only if it is the next Seg of the write at lastTS (a
//     write's chunks are consecutive bytes) or Seg 0 of the write whose Prev is lastTS
//     after lastTS's Last chunk was parsed (by the Prev chain, the next bytes on the
//     wire). A released write's chunks pass this same test when released (its Prev is
//     lastTS, done), so holding changes when bytes are parsed, never where. A discarded
//     re-fire copies a whole write, so whether or not it was genuine the stream stays on a
//     frame boundary. Any chunk that can't be placed ends ALIGNED before its bytes are
//     parsed.
// Consequences: (1) every frame parsed is one the client sent, whole; (2) a stream's
// frames join it in wire order, except for streams in flight at a chain break, which are
// tainted there: frames parsed after a later anchor only reach tainted streams, or
// streams whose HEADERS is parsed after that anchor (DATA ahead of its HEADERS is
// ignored, so it can't start a stream that a later HEADERS would complete); (3) header
// blocks are decoded in encoding order, the decoder restarted at each lost one. A record
// is only emitted from an untainted stream (render), so every record was assembled from
// the client's own frames, in order, on one unbroken chain from an anchor or the
// connection's first write, with each header field either the client's or unknown (left
// out, HdrUnknown).
//
// The one premise not proven: that a committed anchor starts on a frame boundary. It is
// checked, not known, twice. (a) The anchor itself: a write that starts mid-frame passes
// only if its bytes happen to split into plausible client frame headers that end exactly
// at its last byte (TestAlignRandomized measures this; a 3000-seed sweep of it found
// about 1 in 80,000 cut writes, two empty DATA frames; a body can embed such frames
// deliberately, TestAlignAdversarialAnchors).
// (b) The two-write commit: such a W's real successor W' continues the client's stream
// after W, inside or beyond the frame W really started in, so the walk from W's fake
// boundary reads W''s first bytes as a frame header that is not one. That passes
// plausibleClientFrame with p ~0.02 on protobuf-like bytes, and far less on random bytes
// while a stream id bounds the check (~0.003 before any stream id is known
// on a connection whose start is unknown), and every further header the walk meets in W'
// is another such test. W' must be complete, so all of it is checked. A false commit needs
// (a) and (b) at once, and only happens on a connection that is re-aligning (after a lost
// or long-delayed write, or first seen mid-stream). (b) does not help when the fake cover
// ends exactly where a real frame ends -- a body (or a frame's payload) whose last bytes
// are complete client frames, with a write boundary exactly where they start: W' then
// starts on a real boundary and passes. That case needs (a) to fall exactly on a real
// frame end; it is measured (TestAlignAdversarialAnchors), not excluded. This is a
// deferral of the commit, never a parse at a guessed offset: W is parsed from its own offset 0 only after both
// checks. Its cost: a candidate with no successor (the last write before a connection goes
// idle) is committed only when the next write arrives; if none does before Finish (or a
// hold cap forces it out) it is dropped and may leave an uncountable tail. The README documents the residual.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"time"
)

// alignState is a seq-mode connection's alignment state (see the top of this file).
type alignState struct {
	on      bool // the connection's events carry Last/Seg/Prev: this rule applies
	aligned bool

	// The write at lastTS (ALIGNED: the last write parsed, or a re-fire that took its
	// place): its last parsed Seg, whether its Last chunk was parsed, its first chunk,
	// its running hash and length and, once done, whether it started and ended on a
	// frame boundary (whole) and the streams it carried frames for.
	lastTS     uint64
	lastSeg    int
	lastDone   bool
	head       []byte
	h          hash.Hash
	n          int
	sum        [32]byte
	startEmpty bool
	whole      bool
	sids       []sidNote
	manySids   bool

	// cand*: a possible re-fire of the write at lastTS, being received (never parsed).
	cand    bool
	candTS  uint64
	candSeg int
	candH   hash.Hash
	candN   int

	// held: the reorder buffer, writes received but not yet decided, by TS; heldN their
	// bytes. A held write is not in recent until it is released, committed or dropped.
	held  map[uint64]*heldWrite
	heldN int

	// recent: writes seen lately, so that their late or repeated chunks are recognised
	// and a re-fire of one that was parsed is never parsed again (also when UNALIGNED);
	// recentQ is their arrival order, for eviction.
	recent  map[uint64]recentWrite
	recentQ []uint64

	// startKnown: the connection's first write was seen; firstSid: the stream id at
	// which header-block decoding started while that was not known yet.
	startKnown bool
	firstSid   uint32

	// hdrTS: TS of the write that carried the last HEADERS frame committed (parsed);
	// dropTS: the largest TS of a write dropped that may have carried data (not a copy of
	// a parsed write, not the late connection start). dropTS > hdrTS at the end: an
	// uncountable tail (finishConn).
	hdrTS, dropTS uint64
}

// heldWrite is a write in the reorder buffer: its chunks received so far, in Seg order
// from Seg 0 (Data copied), their total length, whether its Last chunk was received, and
// when its first chunk arrived (adapter clock).
type heldWrite struct {
	ts, prev uint64
	chunks   []Chunk
	n        int
	done     bool
	arrived  time.Time
}

func (h *heldWrite) bytes() []byte {
	b := make([]byte, 0, h.n)
	for _, ch := range h.chunks {
		b = append(b, ch.Data...)
	}
	return b
}

// holdLimits are the reorder buffer's bounds (Config, defaults applied).
type holdLimits struct {
	writes, bytes, total int
	timeout              time.Duration
}

func newHoldLimits(cfg Config) holdLimits {
	l := holdLimits{cfg.MaxHeldWrites, cfg.MaxHeldBytes, cfg.MaxHeldBytesTotal, cfg.HoldTimeout}
	if l.writes <= 0 {
		l.writes = DefaultMaxHeldWrites
	}
	if l.bytes <= 0 {
		l.bytes = DefaultMaxHeldBytes
	}
	if l.total <= 0 {
		l.total = DefaultMaxHeldBytesTotal
	}
	if l.timeout <= 0 {
		l.timeout = DefaultHoldTimeout
	}
	return l
}

// anchorHook, when set (tests only), is called with each committed anchor's TS.
var anchorHook func(c *conn, ts uint64)

// sidNote: a stream the write at lastTS carried frames for; final means one of them
// was a HEADERS or CONTINUATION frame or carried END_STREAM, which a client never sends
// twice on a stream (RFC 9113 sections 5.1 and 8.1), so a byte-identical write after
// it can only be a re-fire as far as this stream is concerned.
type sidNote struct {
	sid   uint32
	final bool
}

// recentWrite is what al.recent remembers about a write: whether it was dropped, and,
// once parsed whole (or discarded as a re-fire of a parsed write), its length and hash.
type recentWrite struct {
	dropped bool
	parsed  bool
	n       int
	sum     [32]byte
}

const (
	recentWrites = 256
	maxWriteSids = 32
)

// alignChunk handles one chunk of a seq-mode connection (HandleChunk checked c.proto ==
// protoH2 and that the connection is, or now becomes, seq mode), then lets the reorder
// buffer act on whatever that made possible (settle).
func (a *Adapter) alignChunk(c *conn, ch Chunk) error {
	al := &c.al
	if !al.on {
		al.on = true
		al.lastSeg = -1
		if connStartChunk(ch) {
			al.aligned, al.startKnown = true, true
			c.nextSid = 1
			return a.chainAppend(c, ch)
		}
	}
	if !ch.HasLastOfWrite || !ch.HasPrevTS || !ch.HasSeg {
		// Can't be placed on the chain (only reachable with RequireTS off).
		if h := al.held[ch.TS]; h != nil {
			a.unhold(c, h)
		}
		if al.aligned {
			if err := a.chainBreak(c, ch.TS, true); err != nil {
				return err
			}
		} else {
			a.dropWrite(c, ch.TS)
		}
		return a.settle(c, false)
	}
	if connStartChunk(ch) {
		a.connStart(c)
	}
	if err := a.route(c, ch); err != nil {
		return err
	}
	return a.settle(c, false)
}

// route hands ch to the held write it belongs to, or to the ALIGNED or UNALIGNED rule.
func (a *Adapter) route(c *conn, ch Chunk) error {
	if h := c.al.held[ch.TS]; h != nil {
		return a.heldChunk(c, h, ch)
	}
	if c.al.aligned {
		return a.alignedChunk(c, ch)
	}
	return a.unalignedChunk(c, ch)
}

// connStartChunk reports whether ch starts a connection's first hooked write.
func connStartChunk(ch Chunk) bool {
	return ch.HasSeg && ch.Seg == 0 && ch.HasPrevTS && ch.PrevTS == 0 && !ch.Truncated && bytes.HasPrefix(ch.Data, []byte(h2Preface))
}

// connStart records that the connection's first write was seen after header blocks had
// been decoded from a later anchor: the client's streams before the first block decoded
// were never seen, and nothing else counts them.
func (a *Adapter) connStart(c *conn) {
	al := &c.al
	if al.startKnown {
		return
	}
	al.startKnown = true
	if c.nextSid == 0 {
		c.nextSid = 1 // seqSkipTo counts whatever comes before the first block decoded
		return
	}
	if al.firstSid > 1 {
		n := int64((al.firstSid - 1) / 2)
		a.addStat(func(s *Stats) { s.LostStreams += n })
	}
}

func (a *Adapter) alignedChunk(c *conn, ch Chunk) error {
	al := &c.al
	ts, seg := ch.TS, ch.Seg
	switch {
	case ts == al.lastTS:
		if seg <= al.lastSeg {
			a.addStat(func(s *Stats) { s.DupFrames++ }) // the same event again
			return nil
		}
		if !al.lastDone && seg == al.lastSeg+1 && !ch.Truncated {
			return a.chainAppend(c, ch)
		}
		return a.chainBreak(c, ts, false) // a chunk missing, past Last, or truncated
	case al.cand && ts == al.candTS:
		return a.candidateChunk(c, ch)
	case al.seen(ts):
		a.seenAgain(c, ts)
		return nil
	case connStartChunk(ch):
		// The connection's first write, arriving late: wire-earlier than everything
		// parsed, so dropping it leaves the chain intact (connStart counted its streams).
		a.dropCopy(c, ts)
		return nil
	case ts < al.lastTS:
		// A write not seen yet whose TS is below the chain end's: TS increases along the
		// chain, so it is wire-earlier than everything parsed since the anchor (from before
		// the anchor or a break): dropping it leaves the chain intact.
		a.dropWrite(c, ts)
		return nil
	case al.lastDone && !al.cand && seg == 0 && ch.PrevTS == al.lastTS && !ch.Truncated:
		if bytes.Equal(ch.Data, al.head) {
			// Possibly the write at lastTS reported again.
			al.markRecent(ts)
			if !al.whole {
				return a.chainBreak(c, ts, false)
			}
			al.cand, al.candTS, al.candSeg, al.candN = true, ts, 0, len(ch.Data)
			if al.candH == nil {
				al.candH = sha256.New()
			}
			al.candH.Reset()
			al.candH.Write(ch.Data)
			if ch.LastOfWrite {
				return a.classifyRefire(c)
			}
			return nil
		}
		return a.chainAppend(c, ch)
	case seg == 0 && !ch.Truncated && al.overtaking(ch):
		return a.hold(c, ch, nil)
	}
	return a.chainBreak(c, ts, !ch.Truncated)
}

// overtaking reports whether Seg 0 of a write, in ALIGNED state, may still belong after
// lastTS on the chain once more has arrived: its predecessor is the write at lastTS (or
// the possible re-fire of it) and is not fully received yet, or its predecessor was not
// seen at all. Prev 0 names no write, so it never qualifies.
func (al *alignState) overtaking(ch Chunk) bool {
	switch p := ch.PrevTS; {
	case p == al.lastTS:
		return !al.lastDone
	case al.cand && p == al.candTS:
		return true
	default:
		return p != 0 && !al.seen(p)
	}
}

// chainAppend parses ch as the stream's next bytes.
func (a *Adapter) chainAppend(c *conn, ch Chunk) error {
	al := &c.al
	if ch.Seg == 0 {
		al.lastTS = ch.TS
		al.startEmpty = len(c.buf) == 0
		al.head = append(al.head[:0], ch.Data...)
		if al.h == nil {
			al.h = sha256.New()
		}
		al.h.Reset()
		al.n = 0
		al.sids, al.manySids = al.sids[:0], false
		al.markRecent(ch.TS)
	}
	al.lastSeg, al.lastDone = ch.Seg, ch.LastOfWrite
	al.h.Write(ch.Data)
	al.n += len(ch.Data)
	c.ord.curTS, c.ord.curOK, c.ord.curLate = ch.TS, true, false
	c.buf = append(c.buf, ch.Data...)
	if err := a.parseFrames(c, ch.Truncated); err != nil {
		return err
	}
	if al.aligned && al.lastDone {
		al.whole = al.startEmpty && len(c.buf) == 0
		copy(al.sum[:], al.h.Sum(nil))
		al.pushParsed(al.lastTS, al.sum, al.n)
	}
	return nil
}

func (a *Adapter) candidateChunk(c *conn, ch Chunk) error {
	al := &c.al
	if ch.Seg <= al.candSeg {
		a.addStat(func(s *Stats) { s.DupFrames++ })
		return nil
	}
	if ch.Seg != al.candSeg+1 || ch.Truncated {
		return a.chainBreak(c, ch.TS, false)
	}
	al.candSeg = ch.Seg
	al.candH.Write(ch.Data)
	al.candN += len(ch.Data)
	if ch.LastOfWrite {
		return a.classifyRefire(c)
	}
	return nil
}

// classifyRefire decides a fully received possible re-fire of the (whole) write at
// lastTS: byte-identical, it is discarded; otherwise the chain breaks (its chunks were
// held back, so it can no longer be parsed).
func (a *Adapter) classifyRefire(c *conn) error {
	al := &c.al
	al.cand = false
	var sum [32]byte
	copy(sum[:], al.candH.Sum(nil))
	if al.candN != al.n || al.candSeg != al.lastSeg || sum != al.sum {
		return a.chainBreak(c, al.candTS, false)
	}
	// Discarded. Had it been a genuine identical write, its frames (the original's:
	// whole, on the same streams) would be missing from those streams -- possible only
	// for a stream that write carried nothing but DATA frames without END_STREAM for
	// (sidNote): those requests are tainted.
	if al.manySids {
		for _, s := range c.streams {
			s.taint(false)
		}
	} else {
		for _, n := range al.sids {
			if s := c.streams[n.sid]; s != nil && !n.final {
				s.taint(false)
			}
		}
	}
	al.lastTS = al.candTS // the real successor names the duplicate as its Prev
	al.pushParsed(al.candTS, sum, al.candN)
	a.addStat(func(s *Stats) { s.DupFrames++ })
	return nil
}

// chainBreak ends ALIGNED (see the top of this file), dropping write ts.
func (a *Adapter) chainBreak(c *conn, ts uint64, ooo bool) error {
	a.dropWrite(c, ts)
	return a.breakChain(c, ooo)
}

// breakChain ends ALIGNED: every request in flight is tainted (ooo: why, see
// countDrop), a half-assembled frame is discarded with its stream tainted, and header
// blocks still being assembled can't complete.
func (a *Adapter) breakChain(c *conn, ooo bool) error {
	al := &c.al
	a.addStat(func(s *Stats) { s.ChainBreaks++ })
	al.aligned, al.cand = false, false
	for _, s := range c.streams {
		s.taint(ooo)
		if s.block != nil {
			s.block, s.noBlock = nil, true // its CONTINUATION frames are in dropped writes
		}
	}
	var err error
	if len(c.buf) >= 9 {
		typ, flags := c.buf[3], c.buf[4]
		sid := binary.BigEndian.Uint32(c.buf[5:9]) & 0x7fffffff
		switch s := c.streams[sid]; {
		case s != nil && typ == 0x0 && flags&0x1 != 0:
			// The dropped frame ended its stream: finish it now, as a drop (render counts
			// it), as dropPartial does, rather than leave it waiting for the end.
			s.ended = true
			if s.decoded {
				err = a.emit(c, sid)
			}
		case c.nextSid != 0:
			// (With nextSid 0 no header block was decoded yet: like parseFrames, streams
			// before the first one are not tracked; connStart counts them if it can.)
			err = a.taintFrameStream(c, typ, sid)
		}
	}
	c.buf = nil
	c.taintNextFrame = false
	return err
}

// holdBreak is the chain break at the hold point (a bound exceeded, or a held write
// timed out): a reordering as far as the requests in flight are concerned (OutOfOrder).
// The write at lastTS, if not fully received, and a re-fire candidate being received can
// no longer be parsed: dropped. The held writes stay held, for the UNALIGNED rule.
func (a *Adapter) holdBreak(c *conn) error {
	al := &c.al
	a.addStat(func(s *Stats) { s.HoldBreaks++ })
	if !al.lastDone {
		a.dropWrite(c, al.lastTS)
	}
	if al.cand {
		a.dropWrite(c, al.candTS)
	}
	return a.breakChain(c, true)
}

func (a *Adapter) unalignedChunk(c *conn, ch Chunk) error {
	al := &c.al
	ts := ch.TS
	if al.seen(ts) {
		a.seenAgain(c, ts)
		return nil
	}
	if connStartChunk(ch) {
		if c.synced {
			a.dropCopy(c, ts) // wire-earlier than what was parsed, as in alignedChunk
			return nil
		}
		// Nothing parsed yet: the connection starts here, at offset 0 of its stream.
		al.aligned = true
		return a.chainAppend(c, ch)
	}
	if ch.Seg != 0 || ch.Truncated {
		a.dropWrite(c, ts) // its earlier chunks are late or lost: it can't be complete
		return nil
	}
	return a.hold(c, ch, nil)
}

// heldChunk adds a later chunk to held write h. A chunk missing or truncated means h can
// never be parsed: in ALIGNED a chain break (a loss), else h is dropped.
func (a *Adapter) heldChunk(c *conn, h *heldWrite, ch Chunk) error {
	if ch.Seg < len(h.chunks) {
		a.addStat(func(s *Stats) { s.DupFrames++ }) // the same event again
		return nil
	}
	if h.done || ch.Seg != len(h.chunks) || ch.Truncated {
		a.unhold(c, h)
		if c.al.aligned {
			return a.chainBreak(c, h.ts, false)
		}
		a.dropWrite(c, h.ts)
		return nil
	}
	return a.hold(c, ch, h)
}

// hold puts ch in the reorder buffer: as Seg 0 of a new held write (h nil), or as the
// next chunk of h. If that would exceed a bound: in ALIGNED, the chain breaks here
// (holdBreak) and ch is handled again under the UNALIGNED rule; UNALIGNED, the oldest
// held write is decided now (committed if it can be, else dropped) and ch is handled
// again; with nothing of this connection held, ch's write is dropped.
func (a *Adapter) hold(c *conn, ch Chunk, h *heldWrite) error {
	al := &c.al
	if a.overHold(c, len(ch.Data), h == nil) {
		if al.aligned {
			if err := a.holdBreak(c); err != nil {
				return err
			}
			if err := a.settle(c, false); err != nil {
				return err
			}
			return a.route(c, ch)
		}
		o := al.oldestHeld()
		if o == nil {
			a.dropWrite(c, ch.TS)
			return nil
		}
		if _, err := a.decideHeld(c, o, decideForced); err != nil {
			return err
		}
		if err := a.settle(c, false); err != nil {
			return err
		}
		return a.route(c, ch)
	}
	if h == nil {
		h = &heldWrite{ts: ch.TS, prev: ch.PrevTS, arrived: a.now()}
		if al.held == nil {
			al.held = map[uint64]*heldWrite{}
		}
		al.held[ch.TS] = h
	}
	ch.Data = append([]byte(nil), ch.Data...)
	h.chunks = append(h.chunks, ch)
	h.n += len(ch.Data)
	h.done = ch.LastOfWrite
	al.heldN += len(ch.Data)
	a.heldTotal += len(ch.Data)
	if peak := int64(a.heldTotal); peak > a.heldPeak {
		a.heldPeak = peak
		a.addStat(func(s *Stats) { s.HeldPeak = peak })
	}
	return nil
}

// overHold reports whether holding n more bytes (newWrite: as a new held write) would
// exceed a bound.
func (a *Adapter) overHold(c *conn, n int, newWrite bool) bool {
	return (newWrite && len(c.al.held) >= a.holdLim.writes) || c.al.heldN+n > a.holdLim.bytes || a.heldTotal+n > a.holdLim.total
}

// unhold removes h from the reorder buffer.
func (a *Adapter) unhold(c *conn, h *heldWrite) {
	delete(c.al.held, h.ts)
	c.al.heldN -= h.n
	a.heldTotal -= h.n
}

func (al *alignState) oldestHeld() *heldWrite {
	var o *heldWrite
	for _, h := range al.held {
		if o == nil || h.ts < o.ts {
			o = h
		}
	}
	return o
}

// heldAfter returns the held write whose Prev is ts.
func (al *alignState) heldAfter(ts uint64) *heldWrite {
	for _, h := range al.held {
		if h.prev == ts {
			return h
		}
	}
	return nil
}

func (a *Adapter) expired(h *heldWrite) bool {
	return a.now().Sub(h.arrived) >= a.holdLim.timeout
}

// settle lets the reorder buffer act until it can't (force: decide everything now --
// Finish). ALIGNED: release the held write that continues the chain; if
// none can be and a held write has timed out, break the chain (holdBreak). UNALIGNED:
// decide the oldest held write (decideHeld).
func (a *Adapter) settle(c *conn, force bool) error {
	al := &c.al
	for len(al.held) > 0 {
		if al.aligned {
			if al.lastDone && !al.cand {
				if h := al.heldAfter(al.lastTS); h != nil {
					if err := a.release(c, h); err != nil {
						return err
					}
					continue
				}
			}
			timedOut := force
			for _, h := range al.held {
				timedOut = timedOut || a.expired(h)
			}
			if !timedOut {
				return nil
			}
			if err := a.holdBreak(c); err != nil {
				return err
			}
			continue
		}
		o := al.oldestHeld()
		mode := decideWait
		switch {
		case force:
			mode = decideForced
		case a.expired(o):
			mode = decideTimedOut
		}
		progressed, err := a.decideHeld(c, o, mode)
		if err != nil || !progressed {
			return err
		}
	}
	return nil
}

// release feeds held write h, whose Prev is lastTS, to the ALIGNED rule, Seg 0 first.
// (If it is not complete yet its later chunks follow as they arrive.)
func (a *Adapter) release(c *conn, h *heldWrite) error {
	a.unhold(c, h)
	for _, ch := range h.chunks {
		if !c.al.aligned {
			break // h broke the chain (and was dropped)
		}
		if err := a.alignedChunk(c, ch); err != nil {
			return err
		}
	}
	return nil
}

// decideMode says how long decideHeld may let a held write wait.
type decideMode int

const (
	decideWait     decideMode = iota // it may wait
	decideTimedOut                   // it has timed out
	decideForced                     // a bound was hit, or the input ended (Finish): decide now
)

// decideHeld applies the UNALIGNED rule to held write h, the oldest. It reports whether h
// was decided:
//   - incomplete: wait (timed out or forced: drop);
//   - its Prev not seen: wait (timed out or forced: decide on);
//   - a copy of a write already parsed, or not exactly whole frames (anchorable): drop;
//   - otherwise h is an anchor candidate. With its direct successor s held and complete,
//     the sandbox walks h then s from h's offset 0 (pairPlausible): pass -> commit h (s
//     follows on the chain, released by settle), fail -> drop h (s is the next candidate
//     on its own). Without s complete: wait; forced: drop; timed out: drop only if a
//     younger write is held (so that the oldest-first decision goes on), else keep
//     waiting for the successor -- on a quiet connection it may come any time later, and
//     the wait is bounded by the hold caps and Finish.
func (a *Adapter) decideHeld(c *conn, h *heldWrite, mode decideMode) (bool, error) {
	al := &c.al
	if !h.done {
		if mode == decideWait {
			return false, nil
		}
		a.unhold(c, h)
		a.dropWrite(c, h.ts)
		return true, nil
	}
	if mode == decideWait && h.prev != 0 && !al.seen(h.prev) {
		// Its predecessor may still arrive (h is the oldest held, so that one is not
		// held): then h is placed by the chain, without an anchor. Wait, up to HoldTimeout.
		return false, nil
	}
	b := h.bytes()
	sum := sha256.Sum256(b)
	if al.isParsedDup(h.prev, sum, len(b)) {
		a.unhold(c, h)
		a.dropCopy(c, h.ts) // never parsed twice
		return true, nil
	}
	if !anchorable(c, b) {
		a.unhold(c, h)
		a.dropWrite(c, h.ts)
		return true, nil
	}
	s := al.heldAfter(h.ts)
	if s == nil || !s.done {
		if mode == decideWait || (mode == decideTimedOut && len(al.held) == 1) {
			return false, nil
		}
		a.unhold(c, h)
		a.dropWrite(c, h.ts)
		return true, nil
	}
	a.unhold(c, h)
	if !pairPlausible(c, b, s.bytes()) {
		a.dropWrite(c, h.ts)
		return true, nil
	}
	return true, a.commitAnchor(c, h, b, sum)
}

// commitAnchor parses anchor h (bytes b, hash sum) from offset 0 and makes the
// connection ALIGNED at it.
func (a *Adapter) commitAnchor(c *conn, h *heldWrite, b []byte, sum [32]byte) error {
	al := &c.al
	a.addStat(func(s *Stats) { s.Anchors++ })
	if anchorHook != nil {
		anchorHook(c, h.ts)
	}
	al.markRecent(h.ts)
	al.aligned = true
	al.lastTS, al.lastSeg, al.lastDone = h.ts, len(h.chunks)-1, true
	al.head = append(al.head[:0], h.chunks[0].Data...)
	al.n, al.sum, al.startEmpty = len(b), sum, true
	al.sids, al.manySids = al.sids[:0], false
	c.ord.curTS, c.ord.curOK, c.ord.curLate = h.ts, true, false
	c.buf = b
	if err := a.parseFrames(c, false); err != nil {
		return err
	}
	if al.aligned {
		al.whole = len(c.buf) == 0
		al.pushParsed(al.lastTS, sum, len(b))
	}
	return nil
}

// anchorable is the side-effect-free anchor test: b, from offset 0 (after the client
// preface, if the connection has parsed nothing yet), is exactly a sequence of frames
// whose headers pass plausibleClientFrame, the last ending at b's last byte. It reads
// c.maxSid, c.synced and c.al.startKnown and changes nothing.
func anchorable(c *conn, b []byte) bool {
	if !c.synced && bytes.HasPrefix(b, []byte(h2Preface)) {
		b = b[len(h2Preface):]
		if len(b) == 0 {
			return true
		}
	}
	if len(b) == 0 {
		return false
	}
	rest, ok := walkFrames(c, b)
	return ok && len(rest) == 0
}

// pairPlausible is the side-effect-free successor test of the two-write commit: anchor
// candidate b (anchorable) followed by its direct successor s, walked from b's offset 0,
// meets only frame headers that pass plausibleClientFrame, and at least one of them
// starts in s (s may end mid-frame). With fewer than 9 bytes of s after b's frames there
// is nothing to check, and the pair is not accepted.
func pairPlausible(c *conn, b, s []byte) bool {
	if len(s) < 9 {
		return false
	}
	p := append(append(make([]byte, 0, len(b)+len(s)), b...), s...)
	if !c.synced && bytes.HasPrefix(p, []byte(h2Preface)) {
		p = p[len(h2Preface):]
	}
	_, ok := walkFrames(c, p)
	return ok
}

// walkFrames walks b frame by frame from offset 0, checking each complete frame header
// with plausibleClientFrame, and returns the bytes after the last whole frame (a partial
// frame, or nothing); ok is false at the first implausible header. Reads only.
func walkFrames(c *conn, b []byte) (rest []byte, ok bool) {
	for len(b) >= 9 {
		length := uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		sid := binary.BigEndian.Uint32(b[5:9]) & 0x7fffffff
		if !plausibleClientFrame(c, length, b[3], b[4], b[5]&0x80 != 0, sid) {
			return b, false
		}
		if uint64(len(b)) < 9+uint64(length) {
			return b, true
		}
		b = b[9+length:]
	}
	return b, true
}

// drainHeld decides every held write of c now (forced: Finish, idle eviction).
func (a *Adapter) drainHeld(c *conn) error {
	if !c.al.on || len(c.al.held) == 0 {
		return nil
	}
	return a.settle(c, true)
}

// expireHeld lets every connection's reorder buffer act on held writes that have timed
// out; HandleChunk calls it at most every HoldTimeout/8 while anything is held, so a
// held write's wait is bounded by about 1.125 x HoldTimeout of adapter clock while
// events keep arriving (with none arriving, Finish or the idle sweep decides it).
func (a *Adapter) expireHeld() error {
	if a.heldTotal == 0 {
		return nil
	}
	now := a.now()
	if now.Sub(a.lastHoldScan) < a.holdLim.timeout/8 {
		return nil
	}
	a.lastHoldScan = now
	for _, c := range a.conns {
		if len(c.al.held) > 0 {
			if err := a.settle(c, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// seqSkipTo moves c.nextSid up to sid, the stream a committed HEADERS frame opens: the
// header blocks in between were lost (see the top of this file). Those requests are
// counted lost by skipped, which also restarts the HPACK decoder at that point.
func (a *Adapter) seqSkipTo(c *conn, sid uint32) {
	from := c.nextSid
	for id, s := range c.streams {
		if id >= from && id < sid && !s.decoded {
			delete(c.streams, id) // counted in skipped's range
		}
	}
	a.addStat(func(st *Stats) { st.HdrGaps++ })
	c.nextSid = sid
	a.skipped(c, from, sid)
}

// noteFrameSid records that the write being parsed carried a frame of type typ, with
// flags, for stream sid (see sidNote).
func (al *alignState) noteFrameSid(sid uint32, typ, flags byte) {
	if al.manySids {
		return
	}
	final := typ != 0x0 || flags&0x1 != 0
	for i := range al.sids {
		if al.sids[i].sid == sid {
			al.sids[i].final = al.sids[i].final || final
			return
		}
	}
	if len(al.sids) == maxWriteSids {
		al.manySids = true
		return
	}
	al.sids = append(al.sids, sidNote{sid, final})
}

func (al *alignState) seen(ts uint64) bool {
	_, ok := al.recent[ts]
	return ok
}

// seenAgain handles a chunk of a write already seen that is not being parsed or
// collected: the rest of a dropped write (already counted), or an event repeated.
func (a *Adapter) seenAgain(c *conn, ts uint64) {
	if !c.al.recent[ts].dropped {
		a.addStat(func(s *Stats) { s.DupFrames++ })
	}
}

func (al *alignState) markRecent(ts uint64) {
	if al.recent == nil {
		al.recent = map[uint64]recentWrite{}
	}
	if _, ok := al.recent[ts]; ok {
		return
	}
	al.recent[ts] = recentWrite{}
	al.recentQ = append(al.recentQ, ts)
	if len(al.recentQ) > recentWrites {
		delete(al.recent, al.recentQ[0])
		al.recentQ = al.recentQ[1:]
	}
}

// dropWrite records that write ts is dropped, counting it once in WriteDrops, and that
// it may have carried data (see alignState.dropTS).
func (a *Adapter) dropWrite(c *conn, ts uint64) {
	c.al.dropTS = max(c.al.dropTS, ts)
	a.dropCopy(c, ts)
}

// dropCopy records that write ts is dropped, counting it once in WriteDrops, for a write
// known to carry nothing uncounted: a copy of a write already parsed, or the connection's
// first write arriving late (connStart counts its streams).
func (a *Adapter) dropCopy(c *conn, ts uint64) {
	al := &c.al
	al.markRecent(ts)
	if r := al.recent[ts]; !r.dropped {
		r.dropped = true
		al.recent[ts] = r
		a.addStat(func(s *Stats) { s.WriteDrops++ })
	}
}

func (al *alignState) pushParsed(ts uint64, sum [32]byte, n int) {
	al.markRecent(ts)
	r := al.recent[ts]
	r.parsed, r.n, r.sum = true, n, sum
	al.recent[ts] = r
}

// isParsedDup reports whether a write whose Prev is prev, of length n and hash sum, is a
// re-fire of write prev, remembered as parsed in al.recent (the same window of
// recentWrites writes in which late chunks are recognised).
func (al *alignState) isParsedDup(prev uint64, sum [32]byte, n int) bool {
	r, ok := al.recent[prev]
	return ok && r.parsed && r.n == n && r.sum == sum
}
