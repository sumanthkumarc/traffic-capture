package adapter

import "bytes"

// Chunk is the source-neutral input to the reassembly engine: write-direction payload
// bytes for one captured connection, independent of how they were captured. Today
// every Chunk comes from an ecapture event (handleEvent parses the event, applies the
// direction/dst-port filter and the ecapture text preamble, and calls HandleChunk); a
// later task feeds Chunks built from gor's own raw packet capture of plain h2c gRPC
// through the same HandleChunk, so the whole reassembly/render engine below it needs no
// ecapture-specific knowledge.
type Chunk struct {
	Conn      string // connection key
	TS        uint64 // kernel or capture timestamp, ns
	HasTS     bool
	Data      []byte // write-direction payload bytes
	Truncated bool

	// LastOfWrite reports that Data ends the hooked write it is a chunk of (ecapture's
	// "Last:1"); only meaningful when HasLastOfWrite. Without it, a chunk shorter than
	// ecaptureMaxChunk is taken as its write's last and a full-size one as possibly
	// followed by more of the same write. Only used by TS-ordering admission (HasTS).
	LastOfWrite    bool
	HasLastOfWrite bool

	// PrevTS is the TS of the previous hooked write on the same connection (ecapture's
	// "Prev:", 0 for its first); only meaningful when HasPrevTS. The Prev links chain a
	// connection's writes in wire order (align.go). Only used for HTTP/2.
	PrevTS    uint64
	HasPrevTS bool

	// Seg is the chunk's index within its hooked write (ecapture's "Seg:"); only
	// meaningful when HasSeg. A gap (a chunk ecapture never delivered) or a later chunk
	// seen before an earlier one can then be told from in-order chunks. An HTTP/2
	// connection whose first TS-bearing chunk has Last, Prev and Seg is handled by
	// align.go; any other TS-bearing connection by order.go's admit.
	Seg    int
	HasSeg bool

	// Direction is which way Data went: DirWrite (the zero value: request bytes) or
	// DirRead. A DirRead chunk reaches only a registered Decoder whose WantsRead is true
	// (decoder.go); everything else ignores it. handleEvent builds DirRead chunks only
	// under Config.Direction "both"; under "read" (inbound capture) the read events are
	// the request stream and arrive here as DirWrite; under "requests" they stay DirRead
	// with request set.
	Direction Direction

	// request marks a DirRead chunk that is nevertheless a request stream (Config.Direction
	// "requests": a server's reads on its own port, on a connection of its own): the
	// built-in decoders parse it as write-direction bytes, and a registered decoder is
	// fed it as DirRead (handleExtWrite). Set by handleEvent only.
	request bool
}

// HandleChunk feeds one Chunk into the reassembly engine: per-connection lookup and
// idle-tracking, protocol detection, TS-ordering admission (only when ch.HasTS -- a
// Chunk with HasTS false bypasses it entirely, same as an ecapture event without patch
// 0003's TS), and HTTP/1.1 or HTTP/2 parsing. Direction and destination-port filtering
// are the caller's responsibility before building the Chunk (handleEvent does this for
// ecapture events): ch.Data here is already payload for an accepted destination,
// write-direction unless ch.Direction says DirRead.
//
// Config.Protocols may pin the protocol (skipping detection). Otherwise a connection
// whose first write detectProto rejects is offered to every registered Decoder's Sniff
// (decoder.go) before it is dropped; a connection a registered decoder took is fed to
// it (handleExtWrite) and never reaches the HTTP/1.1 or HTTP/2 code below.
func (a *Adapter) HandleChunk(ch Chunk) error {
	if ch.Direction == DirRead && !ch.request {
		// Only a registered decoder that asked for them sees read-direction bytes; the
		// built-in HTTP decoders, and a connection no decoder owns yet, ignore them.
		c := a.conns[ch.Conn]
		if c == nil || c.proto != protoExt || !c.ext.wantsRead {
			return nil
		}
		c.lastSeen = a.now()
		return a.handleExtRead(c, ch)
	}
	if ch.Truncated {
		a.addStat(func(s *Stats) { s.Truncated++ })
	}
	if err := a.expireHeld(); err != nil { // reorder buffer timeouts (align.go)
		return err
	}

	c, ok := a.conns[ch.Conn]
	if !ok {
		c = newConn(a.now())
		c.id = ch.Conn
		a.conns[ch.Conn] = c
		a.addStat(func(s *Stats) { s.Conns++ })
	}
	c.lastSeen = a.now()

	extData := ch.Data
	if c.proto == protoUnknown {
		switch {
		case a.pin.dec != nil: // --proto <registered decoder>: no sniffing at all
			a.startExt(c, a.pin.dec)
		case a.pin.proto != protoUnknown: // --proto h1|h2: detectProto skipped
			c.proto = a.pin.proto
		case !detectProto(c, ch.Data):
			// Garbage, or an attach mid-request/mid-frame where the first captured
			// bytes aren't a boundary: can't tell the protocol from this write. Unless
			// a registered decoder takes it (or asks for more bytes, which are then
			// buffered), drop it (not buffered at all) and try detection again on the
			// next chunk (ResyncDrops; sniffExt).
			data, handled := a.sniffExt(c, ch)
			if handled {
				return nil
			}
			extData = data
		default:
			a.dropSniffBuf(c) // no-op unless a registered decoder said SniffMore
		}
		if c.proto == protoH1 && !a.h1Warned {
			a.h1Warned = true
			if a.cfg.Warn != nil {
				a.cfg.Warn(h1ExperimentalWarning)
			}
		}
	}

	if c.proto == protoExt {
		return a.handleExtWrite(c, ch, extData)
	}

	c.ord.curOK = false
	if ch.HasTS && c.proto == protoH2 && (c.al.on || (!c.ord.seen && ch.HasLastOfWrite && ch.HasPrevTS && ch.HasSeg)) {
		// HTTP/2 with ecapture patch 0004's Last/Seg/Prev (decided by the connection's
		// first TS-bearing event): the staged-anchor alignment rule (align.go) decides
		// what is parsed, and parses it.
		return a.alignChunk(c, ch)
	}
	if ch.HasTS {
		// Whether ch ends its write: ecapture's Last field whenever the event carries
		// it, on every protocol (HTTP/1.1 too), else the chunk-size rule. The size rule
		// alone is wrong for ecapture's tcp module, which segments a write per iovec: a
		// non-final segment may be shorter than ecaptureMaxChunk at an iovec boundary
		// (writev), and taking it as the write's end would let the next write be
		// spliced into a request whose remaining bytes have not arrived yet.
		writeDone := len(ch.Data) < ecaptureMaxChunk
		if ch.HasLastOfWrite {
			writeDone = ch.LastOfWrite
		}
		admitted, err := a.admit(c, ch.TS, ch.Data, writeDone)
		if err != nil || !admitted {
			return err
		}
	}

	if c.proto == protoH2 {
		c.buf = append(c.buf, ch.Data...)
		return a.parseFrames(c, ch.Truncated)
	}

	// HTTP/1.1 has no frame boundary to dedup at (unlike parseFrames's per-stream DATA
	// comparison), so catch a whole-chunk re-fire here, before it ever reaches buf.
	// Narrowly scoped to avoid two different false-positive classes a body made of
	// long repeated-byte runs would otherwise hit (the same content is byte-identical
	// everywhere, so plain "equals the previous chunk" is unsafe on its own):
	//   - len(c.buf) > 0: only while a request is still being assembled. Once a
	//     request completes and c.buf drains to empty, lastH1Chunk is cleared below, so
	//     a brand-new request's first chunk is never compared against an unrelated,
	//     already-finished request's last chunk.
	//   - looksLikeH1Request(data): only when the candidate duplicate itself looks like
	//     a fresh request's opening bytes. ecapture's uprobe re-fire (see parseFrames's
	//     comment) happens on function entry, i.e. at the start of a write — so a
	//     genuine re-fire duplicates the *header* chunk, not an arbitrary interior body
	//     chunk. A pure body-continuation chunk that happens to equal its predecessor
	//     (plausible when the body is long repeated-byte padding) is left alone and
	//     trusted as real, matching the DATA-frame dedup's own documented limitation
	//     for the same reason on the HTTP/2 side (see the DATA-frame dedup in h2conn.go).
	if len(c.buf) > 0 && len(ch.Data) > 0 && looksLikeH1Request(ch.Data) && bytes.Equal(ch.Data, c.lastH1Chunk) {
		a.addStat(func(s *Stats) { s.DupFrames++ })
		return nil
	}
	c.lastH1Chunk = ch.Data
	c.buf = append(c.buf, ch.Data...)
	parseErr := a.parseH1(c, ch.Truncated)
	if len(c.buf) == 0 {
		c.lastH1Chunk = nil
	}
	return parseErr
}
