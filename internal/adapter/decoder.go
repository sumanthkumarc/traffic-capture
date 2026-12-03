package adapter

// Protocol decoder registry.
//
// The adapter's built-in decoders, HTTP/1.1 and HTTP/2, are wired into HandleChunk
// directly: they share the reorder/alignment machinery (order.go, align.go) and the
// frozen HTTP stats identity, and are not ported onto this interface. Every other wire
// protocol (Redis RESP, the Postgres wire protocol, MySQL, ...) is a Decoder: a package
// under internal/decoder/<name> whose init() calls RegisterDecoder, plus one blank
// import in cmd/tcap. HandleChunk, the sinks and the encoders need no change for it.

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// Direction is which way a Chunk's bytes went on the captured connection, seen from
// the captured (client) process.
type Direction uint8

const (
	// DirWrite is bytes the captured process wrote (requests). It is the zero value, so
	// every Chunk built without a Direction is write-direction.
	DirWrite Direction = iota
	// DirRead is bytes the captured process read (responses). Only a registered
	// Decoder whose WantsRead is true ever sees them.
	DirRead
)

// Sniff is a Decoder's verdict on a connection's first write-direction bytes.
type Sniff uint8

const (
	SniffNo   Sniff = iota // not this protocol
	SniffMore              // can't tell yet: ask again with more bytes
	SniffYes               // this protocol: the connection is the decoder's from now on
)

// Built-in and reserved Config.Protocols / --proto values.
const (
	ProtoAuto = "auto" // built-in sniff, then every registered decoder's Sniff
	ProtoH1   = "h1"   // the built-in HTTP/1.1 decoder
	ProtoH2   = "h2"   // the built-in HTTP/2 decoder
)

// Decoder is a registered wire-protocol decoder (anything but HTTP/1.1 and HTTP/2,
// which are built in). One Decoder serves every connection; NewConn makes the
// per-connection state.
//
// Credentials are the decoder's job. The adapter strips the credential headers from
// HTTP requests (DefaultStripHeaders) before they become records; it cannot know where
// another protocol carries a secret, so a decoder MUST redact or drop it before
// emitting a record, never pass it to a sink. Examples that must be redacted by the
// decoder: Redis AUTH (and HELLO ... AUTH), the Postgres PasswordMessage (and the SASL
// messages that carry the same secret). A decoder never logs record contents either:
// warn is for operator-facing conditions only.
//
// Duplicates are the decoder's job too, for now. ecapture's uprobe can re-fire a write
// (report the same write twice); the built-in HTTP/2 paths drop such repeats, but the
// adapter does not yet for registered decoders (that needs a Prev-chain check for their
// connections). A decoder over the TLS source must tolerate an exact repeat of the
// previous write, or deduplicate it itself, or it emits duplicate records.
type Decoder interface {
	// Name is the --proto value that pins this decoder and the record's Common.Proto
	// convention. "auto", "h1" and "h2" are reserved: RegisterDecoder panics on them.
	Name() string
	// Sniff is called on a connection's first write-direction bytes, after the
	// built-in HTTP/1.1 and HTTP/2 detection rejected them, in sorted-name order across
	// registered decoders; the first SniffYes wins. After a SniffMore the adapter calls
	// it again with those bytes and the next chunk's appended (up to ecaptureMaxChunk
	// in total). It must not retain firstWrite.
	Sniff(firstWrite []byte) Sniff
	// WantsRead reports whether read-direction (DirRead) chunks are delivered to Feed
	// too, e.g. to pair requests with responses. When false they are ignored.
	WantsRead() bool
	// NewConn returns the state for one connection, id being its Chunk.Conn key. emit
	// hands one finished record to the adapter's sink (the adapter fills a zero
	// Common.ID and an empty Common.Source; it counts nothing: the decoder counts the
	// record in its own Stats().Emitted, which becomes Stats.ExtEmitted, never the
	// HTTP-only Stats.Emitted). A record the configured output format cannot encode
	// (sink.ErrUnsupportedRecord, e.g. gor) is dropped, not an error: emit returns nil,
	// and the adapter moves that record from the decoder's Emitted to its Lost in
	// Stats.Ext* and warns once per kind and format. Any other non-nil error from
	// it is the sink's and must be returned from Feed or Flush. warn reaches the
	// operator (Config.Warn) and must never carry record contents.
	NewConn(id string, emit func(record.Record) error, warn func(string)) ConnDecoder
}

// ConnDecoder is one connection's decoder state. The adapter calls it from a single
// goroutine.
type ConnDecoder interface {
	// Feed gives the decoder the connection's next bytes in wire order per direction
	// (write-direction chunks are TS-admitted first, see order.go). truncated: ecapture
	// cut this chunk, so bytes after it on the wire are missing.
	Feed(data []byte, dir Direction, truncated bool) error
	// Resync: bytes were lost (or delivered out of order and dropped) before the next
	// Feed. Drop in-flight state and treat what follows as tainted until a protocol
	// boundary; count what was lost in DecoderStats.Lost. Known limitation: it is called
	// for chunks admission drops, late writes and Seg gaps, but not for a whole write
	// lost between two complete ones, which only ecapture's Prev links reveal (not yet
	// checked for registered decoders).
	Resync()
	// Flush: the connection is going away (idle eviction or shutdown). Emit what is
	// complete, discard partials (DecoderStats.Partial); never emit a possibly corrupt
	// record.
	Flush() error
	// Stats returns the decoder's running counters for this connection.
	Stats() DecoderStats
}

// DecoderStats are one connection's decoder counters. Their identity, summed over
// connections into Stats.Ext*: Emitted + Partial + Lost == Requests (each request the
// decoder saw the start of ends in exactly one of the three).
type DecoderStats struct {
	Requests, Emitted, Partial, Lost int64
}

var (
	decodersMu sync.RWMutex
	decoders   = map[string]Decoder{}
)

// RegisterDecoder makes d available to auto-detection and to --proto <d.Name()>. It is
// meant to be called from the decoder package's init(); it panics on a reserved name
// (auto, h1, h2), an empty name, or a name already registered.
func RegisterDecoder(d Decoder) {
	name := d.Name()
	switch name {
	case "", ProtoAuto, ProtoH1, ProtoH2:
		panic(fmt.Sprintf("adapter: RegisterDecoder: reserved decoder name %q", name))
	}
	decodersMu.Lock()
	defer decodersMu.Unlock()
	if _, dup := decoders[name]; dup {
		panic(fmt.Sprintf("adapter: RegisterDecoder: decoder %q already registered", name))
	}
	decoders[name] = d
}

// Decoders returns every registered decoder, sorted by name.
func Decoders() []Decoder {
	decodersMu.RLock()
	defer decodersMu.RUnlock()
	out := make([]Decoder, 0, len(decoders))
	for _, d := range decoders {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

func lookupDecoder(name string) (Decoder, bool) {
	decodersMu.RLock()
	defer decodersMu.RUnlock()
	d, ok := decoders[name]
	return d, ok
}

// protocolValues returns every accepted Config.Protocols value: auto, h1, h2, then
// the registered decoders by name.
func protocolValues() []string {
	vals := []string{ProtoAuto, ProtoH1, ProtoH2}
	for _, d := range Decoders() {
		vals = append(vals, d.Name())
	}
	return vals
}

// DecoderHelpText describes --proto for tcap's --help: the built-in protocols and every
// registered decoder.
func DecoderHelpText() string {
	var b strings.Builder
	b.WriteString("Protocols (--proto, default auto):\n")
	b.WriteString("  auto   detect per connection: h1 or h2, else each registered decoder\n")
	b.WriteString("  h1     HTTP/1.1 (built in, auto-detected)\n")
	b.WriteString("  h2     HTTP/2 (built in, auto-detected)\n")
	ds := Decoders()
	for _, d := range ds {
		fmt.Fprintf(&b, "  %-6s registered decoder (auto-detected)\n", d.Name())
	}
	if len(ds) == 0 {
		b.WriteString("  (no other decoder is registered in this build)\n")
	}
	return b.String()
}

// Validate checks Config.Protocols: nil, empty or ["auto"] (auto-detection), or one of
// "h1", "h2" or a registered decoder's name (pinned for every connection); and
// Config.Direction: "", "write", "read", "both" or "requests". NewWithSink panics on a Config that
// fails it, so a caller taking Protocols from user input calls Validate first (the
// supervisor does, in ParseArgs).
func (c Config) Validate() error {
	switch c.Direction {
	case "", DirectionWrite, DirectionRead, DirectionBoth, DirectionRequests:
	default:
		return fmt.Errorf("direction must be one of %s, %s, %s or %s, got %q", DirectionWrite, DirectionRead, DirectionBoth, DirectionRequests, c.Direction)
	}
	p := c.Protocols
	if len(p) == 0 || (len(p) == 1 && slices.Contains(protocolValues(), p[0])) {
		return nil
	}
	return fmt.Errorf("protocol must be one of %s, got %q", strings.Join(protocolValues(), ", "), strings.Join(p, ","))
}

// protoPin is Config.Protocols resolved by NewWithSink: a pinned built-in (proto), a
// pinned registered decoder (dec), or neither (auto: cands are sniffed).
type protoPin struct {
	proto protoKind // protoH1 or protoH2 when a built-in is pinned
	dec   Decoder   // a pinned registered decoder
	cands []Decoder // auto: the registered decoders, in sorted-name order
}

func resolveProtocols(p []string) protoPin {
	if len(p) == 1 {
		switch p[0] {
		case ProtoH1:
			return protoPin{proto: protoH1}
		case ProtoH2:
			return protoPin{proto: protoH2}
		case ProtoAuto:
		default:
			d, _ := lookupDecoder(p[0]) // Validate passed
			return protoPin{dec: d}
		}
	}
	return protoPin{cands: Decoders()}
}

// extState is a connection's registered-decoder state: sniffN while c.proto is still
// protoUnknown, the rest once it is protoExt.
type extState struct {
	dec       ConnDecoder
	wantsRead bool
	seen      DecoderStats // dec.Stats(), adjusted for unsup, as last added to Adapter.stats
	gap       bool         // Resync already called for the current gap
	segOK     bool         // segTS/seg describe the last write-direction chunk fed
	segTS     uint64
	seg       int
	sniffN    int64 // chunks buffered in c.buf after a decoder's SniffMore
	unsup     int64 // records emit dropped as sink.ErrUnsupportedRecord (Emitted -> Lost)
}

// sniffExt runs, while c.proto is protoUnknown and detectProto rejected ch.Data, each
// registered decoder's Sniff on ch.Data (appended to any bytes buffered after an
// earlier SniffMore). On a SniffYes it hands c to that decoder and returns the bytes to
// feed it, with handled false; otherwise the chunk was consumed (buffered for a
// SniffMore, or today's undecidable drop) and handled is true.
func (a *Adapter) sniffExt(c *conn, ch Chunk) (data []byte, handled bool) {
	data = ch.Data
	if len(c.buf) > 0 {
		data = append(c.buf, ch.Data...)
	}
	more := false
	if len(data) <= ecaptureMaxChunk {
		for _, d := range a.pin.cands {
			switch d.Sniff(data) {
			case SniffYes:
				c.buf = nil
				c.ext.sniffN = 0
				a.startExt(c, d)
				return data, false
			case SniffMore:
				more = true
			}
		}
	}
	if more {
		c.buf = append(c.buf[:0:0], data...)
		c.ext.sniffN++
		return nil, true
	}
	// Today's undecidable drop, for this chunk and any buffered before it.
	n := c.ext.sniffN + 1
	c.buf = nil
	c.ext.sniffN = 0
	a.addStat(func(s *Stats) { s.ResyncDrops += n })
	return nil, true
}

// dropSniffBuf discards bytes buffered after a SniffMore once detectProto decided the
// connection on a later chunk: they were not HTTP, and are counted as the undecidable
// drops they would have been on arrival without a registered decoder. A no-op unless a
// registered decoder said SniffMore.
func (a *Adapter) dropSniffBuf(c *conn) {
	if n := c.ext.sniffN; n > 0 {
		c.buf = nil
		c.ext.sniffN = 0
		a.addStat(func(s *Stats) { s.ResyncDrops += n })
	}
}

// startExt hands c to registered decoder d.
func (a *Adapter) startExt(c *conn, d Decoder) {
	c.proto = protoExt
	c.ext.dec = d.NewConn(c.id, func(r record.Record) error { return a.emitExt(c, r) }, a.warn)
	c.ext.wantsRead = d.WantsRead()
	a.addStat(func(s *Stats) { s.ExtConns++ })
}

// emitExt is the emit func c's ConnDecoder gets: it fills what only the adapter knows
// (the record id and the capture source) when the decoder left them zero, then writes
// through writeRecord, the sink path every HTTP record takes too. It does not touch
// Stats.Emitted (HTTP-only): the decoder's Stats().Emitted is Stats.ExtEmitted.
//
// A record an output's format cannot encode (sink.ErrUnsupportedRecord: gor, for any
// non-HTTP kind) does not stop the adapter, so one auto-detected connection can't end
// an HTTP capture: it is counted in c's ext Lost (syncExtStats) and warned about once
// per kind and format, and emit returns nil. The supervisor rejects a pinned decoder
// with a gor output up front. With several outputs, a record another output did accept
// is still counted lost (fanout returns the first error).
func (a *Adapter) emitExt(c *conn, r record.Record) error {
	m := r.Meta()
	if m.ID == ([12]byte{}) {
		m.ID = a.newID()
	}
	if m.Source == "" {
		m.Source = a.source
	}
	err := a.writeRecord(r)
	if !errors.Is(err, sink.ErrUnsupportedRecord) {
		return err
	}
	c.ext.unsup++
	key := r.Kind() + "\x00" + err.Error() // the error names the format and the kind, never contents
	if !a.unsupWarned[key] {
		if a.unsupWarned == nil {
			a.unsupWarned = map[string]bool{}
		}
		a.unsupWarned[key] = true
		a.warn(fmt.Sprintf("records of kind %q cannot be encoded by the configured format and were dropped", r.Kind()))
	}
	return nil
}

// warn passes an operator-facing message to Config.Warn, if set.
func (a *Adapter) warn(msg string) {
	if a.cfg.Warn != nil {
		a.cfg.Warn(msg)
	}
}

// handleExtWrite feeds one write-direction chunk (data: ch.Data, or the sniffed
// concatenation) to c's registered decoder. A TS-bearing chunk goes through admit
// (order.go) and a Seg check first; a chunk admit drops, a write older than one already
// fed, or a missing Seg is a Resync (once per gap), never Stats.LostStreams: the
// decoder's own Stats().Lost accounts for it.
//
// A "requests"-mode read chunk (ch.request) takes this path too -- its connection's
// bytes are a request stream -- but is fed with its true direction, DirRead, and only
// to a decoder whose WantsRead is true.
func (a *Adapter) handleExtWrite(c *conn, ch Chunk, data []byte) error {
	x := &c.ext
	dir := DirWrite
	if ch.request && ch.Direction == DirRead {
		if !x.wantsRead {
			return nil
		}
		dir = DirRead
	}
	if ch.HasTS {
		writeDone := len(ch.Data) < ecaptureMaxChunk
		if ch.HasLastOfWrite {
			writeDone = ch.LastOfWrite
		}
		admitted, err := a.admit(c, ch.TS, ch.Data, writeDone)
		if err != nil {
			return err
		}
		if !admitted || c.ord.curLate {
			// Its bytes can't be placed in wire order: dropped.
			a.extResync(c)
			return nil
		}
		if ch.HasSeg {
			if x.segOK && (ch.TS == x.segTS && ch.Seg != x.seg+1 || ch.TS != x.segTS && ch.Seg != 0) {
				a.extResync(c) // a chunk of this write, or the start of it, never arrived
			}
			x.segOK, x.segTS, x.seg = true, ch.TS, ch.Seg
		}
	}
	x.gap = false
	err := x.dec.Feed(data, dir, ch.Truncated)
	a.syncExtStats(c)
	return err
}

// handleExtRead feeds a read-direction chunk to c's decoder, in arrival order (no TS
// admission: that orders the write direction).
func (a *Adapter) handleExtRead(c *conn, ch Chunk) error {
	err := c.ext.dec.Feed(ch.Data, DirRead, ch.Truncated)
	a.syncExtStats(c)
	return err
}

// extResync tells c's decoder bytes were lost, once per gap.
func (a *Adapter) extResync(c *conn) {
	if c.ext.gap {
		return
	}
	c.ext.gap = true
	c.ext.dec.Resync()
	a.syncExtStats(c)
}

// flushExt flushes c's registered decoder, if it has one, as the connection goes away.
func (a *Adapter) flushExt(c *conn) error {
	if c.proto != protoExt {
		return nil
	}
	err := c.ext.dec.Flush()
	a.syncExtStats(c)
	return err
}

// syncExtStats adds what c's decoder counted since the last call to Stats.Ext*, so a
// Stats snapshot (taken on any goroutine, e.g. the stats tick) includes every live
// connection's counters without calling into a decoder off the Run goroutine.
func (a *Adapter) syncExtStats(c *conn) {
	cur := c.ext.dec.Stats()
	// Records the sink refused as unsupported: the decoder counted them emitted (emit
	// returned nil); they are lost.
	cur.Emitted -= c.ext.unsup
	cur.Lost += c.ext.unsup
	prev := c.ext.seen
	c.ext.seen = cur
	if cur == prev {
		return
	}
	a.addStat(func(s *Stats) {
		s.ExtRequests += cur.Requests - prev.Requests
		s.ExtEmitted += cur.Emitted - prev.Emitted
		s.ExtPartial += cur.Partial - prev.Partial
		s.ExtLost += cur.Lost - prev.Lost
	})
}
