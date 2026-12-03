// Package adapter turns ecapture `gotls --text-source hook` JSONL events (and the
// plain source's Chunks) into finished request records.
//
// It reassembles client-side (direction=write) HTTP/2 streams and HTTP/1.1 requests
// per connection, decodes headers with a tolerant HPACK decoder (internal/h2), strips
// the credential headers (DefaultStripHeaders -- authorization, proxy-authorization,
// x-amz-security-token -- plus any Config.StripHeaders), and hands each finished
// request to a sink.Sink as a record.Request (New's io.Writer form encodes it as a
// goreplay "1" (request) record).
package adapter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/sumanthkumarc/traffic-capture/internal/h2"
	"github.com/sumanthkumarc/traffic-capture/internal/record"
	"github.com/sumanthkumarc/traffic-capture/internal/sink"
)

// payloadSeparator ends every record New's io.Writer form writes.
const payloadSeparator = sink.GorPayloadSeparator

// connIdleTimeout/sweepIdleInterval bound a.conns memory: ecapture events carry no
// close signal, so a connection that goes quiet (process exited, FD reused, etc.)
// would otherwise sit in the map forever. The sweep itself is cheap (one map scan) but
// still only runs this often, not on every line.
const (
	connIdleTimeout   = 5 * time.Minute
	sweepIdleInterval = time.Minute
)

// protoKind is the per-connection protocol decided by detectProto (or pinned by
// Config.Protocols, or taken by a registered Decoder's Sniff: protoExt). It starts
// protoUnknown (the zero value) and is set at most once per connection: after that, the
// connection stays HTTP/1.1, HTTP/2 or the registered decoder's for its lifetime even
// if later data looks inconsistent (that's handled by each protocol's own resync logic
// instead).
type protoKind int

const (
	protoUnknown protoKind = iota
	protoH1
	protoH2
	protoExt // a registered Decoder (decoder.go); its state is conn.ext
)

// maxH2FrameLength is the largest length a "plausible" HTTP/2 frame header may declare
// (2^24 - 1 per RFC 7540, here 16384 KiB), used only to decide protocol on a
// connection's first data -- parseFrames enforces its own (slightly different) bound
// once a connection is already committed to HTTP/2.
const maxH2FrameLength = 16384 * 1024

// looksLikeH2FrameHeader reports whether data could plausibly open an HTTP/2 frame
// header: at least 9 bytes, a known frame type (<=9), and a sane declared length.
func looksLikeH2FrameHeader(data []byte) bool {
	if len(data) < 9 {
		return false
	}
	length := uint32(data[0])<<16 | uint32(data[1])<<8 | uint32(data[2])
	typ := data[3]
	return typ <= 9 && length <= maxH2FrameLength
}

// detectProto decides c.proto from a connection's first captured write (or, for a
// connection whose first several writes were undecidable, its first decidable one): the
// HTTP/2 preface or a plausible HTTP/2 frame header means HTTP/2 (covers both a fresh
// connection and one ecapture attached to mid-stream, right on a frame boundary); a
// recognized HTTP/1.1 method means HTTP/1.1. Anything else -- garbage, or an attach
// mid-request/mid-frame where the first captured bytes aren't a boundary -- is not yet
// decidable; the caller drops this event's data and tries again on the next one.
func detectProto(c *conn, data []byte) bool {
	switch {
	case bytes.HasPrefix(data, []byte(h2Preface)), looksLikeH2FrameHeader(data):
		c.proto = protoH2
	case looksLikeH1Request(data):
		c.proto = protoH1
	default:
		return false
	}
	return true
}

// Config configures an Adapter.
type Config struct {
	DstHost string // host only, lowercase; "" disables the authority guard
	DstPort int    // remote port to accept; 0 = any
	// AllowAuthorities are extra names the authority guard accepts besides DstHost
	// (host only, lowercase, no port), for front doors where the connect host differs
	// from :authority/Host. They only add to DstHost: with DstHost "" the guard stays
	// off whatever this list holds.
	AllowAuthorities []string
	// LogFunc receives ecapture process logs (warn/error, any msg containing "dst
	// filter", and the tcp module's info-level "tcp module: hooks=" and "tcp module:
	// WARNING:" lines), with their other zerolog fields; may be nil.
	LogFunc func(level, msg string, fields []LogField)
	Now     func() time.Time // nil = time.Now

	// RequireTS makes a write event without ecapture patch 0003's TS field an error
	// (Run returns errNoTS) instead of falling back to reassembly without the
	// out-of-order protection, and likewise one without patch 0004's Last, Seg and Prev
	// fields (errNoWriteSeq) instead of falling back to the chunk-size rules. The
	// supervisor sets it: its bundled ecapture has 0003 and 0004.
	RequireTS bool

	// Warn receives adapter warnings meant for the operator (today: the first HTTP/1.1
	// connection, whose reassembly is not protected against out-of-order delivery);
	// may be nil.
	Warn func(msg string)

	// Reorder buffer (align.go), for HTTP/2 connections whose events carry Last/Seg/Prev:
	// a write that arrives before its predecessor is held, up to these bounds, instead of
	// breaking the chain. Zero means the default (DefaultMaxHeldWrites and so on).
	MaxHeldWrites     int           // per connection
	MaxHeldBytes      int           // per connection
	MaxHeldBytesTotal int           // across the adapter
	HoldTimeout       time.Duration // from the write's first chunk's arrival (adapter clock)

	// IDFunc returns each emitted record's id; nil means 12 random bytes. Tests pin it.
	IDFunc func() [12]byte

	// Source is the capture source every record.Request is labelled with: "tls" (the
	// default, also for "") or "plain".
	Source string

	// StripHeaders are header names, matched case-insensitively, removed from every
	// request before the record.Request exists (counted in Stats.AuthRedacted). They add
	// to DefaultStripHeaders, never replace them: nil or empty means DefaultStripHeaders
	// alone, and a caller cannot stop authorization being stripped by passing its own
	// list (the supervisor passes the already merged list; merging again is a no-op).
	StripHeaders []string

	// Direction selects which ecapture events are taken, by their JSON "direction":
	//   - "write" (the default, also for ""): write events only, as DirWrite chunks --
	//     the captured process's own writes are its requests (gotls; ecapture tcp
	//     --direction send, outbound capture on a client). Read events are dropped.
	//   - "read": INBOUND plaintext capture on a server (ecapture tcp --direction recv):
	//     the server's socket reads are its clients' requests, so read events become
	//     DirWrite chunks -- from the parsers' point of view they ARE the request
	//     stream, and the built-in HTTP/1.1 and HTTP/2 decoders (and registered
	//     decoders) parse them as such. Write events (the server's responses) are
	//     dropped.
	//   - "both": write events as DirWrite chunks and read events as DirRead chunks.
	//     The built-in decoders ignore DirRead (they parse requests only); a
	//     registered Decoder whose WantsRead is true gets both directions.
	//   - "requests": read and write events are both REQUEST streams, on different
	//     connections (ecapture tcp --direction both with --local-port and --dst: a
	//     server's reads on its own port, and a client's writes to the destination;
	//     their uuids differ, the direction token included). The built-in decoders
	//     parse both as requests, each connection on its own; a registered Decoder
	//     still learns each chunk's true direction (Feed's dir: DirRead for a read
	//     event, which it gets only if its WantsRead is true).
	// The DstPort filter applies in every mode, as before; ecapture tcp events carry
	// no dst_port, so its callers leave DstPort 0 (the module filters in the kernel).
	// NewWithSink panics on any other value: validate user input with Validate first.
	Direction string

	// Protocols selects how each connection's protocol is decided (see Validate): nil,
	// empty or ["auto"] means built-in detection (HTTP/2, HTTP/1.1), then every
	// registered Decoder's Sniff in sorted-name order; ["h1"] or ["h2"] pins that
	// built-in for every connection (detection skipped); [<name>] pins that registered
	// decoder for every connection (all sniffing skipped). NewWithSink panics on any
	// other value: validate user input with Validate first.
	Protocols []string
}

// DefaultStripHeaders are the credential headers every request loses, whatever
// Config.StripHeaders says: authorization, proxy-authorization and
// x-amz-security-token. It is record.CredentialHeaders (the same slice; see there for
// why each), the one list the sink and grpcdecode guards check as well. A replayer must
// inject its own credentials (and re-sign SigV4 requests).
var DefaultStripHeaders = record.CredentialHeaders

// MergeStripHeaders returns the effective strip list for Config.StripHeaders = extra:
// DefaultStripHeaders followed by extra, lowercased, without duplicates (each name
// where it first appears).
func MergeStripHeaders(extra []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range [][]string{DefaultStripHeaders, extra} {
		for _, name := range list {
			name = strings.ToLower(name)
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// Defaults for the reorder buffer's bounds (Config.MaxHeldWrites and so on; align.go).
const (
	DefaultMaxHeldWrites     = 64
	DefaultMaxHeldBytes      = 4 << 20
	DefaultMaxHeldBytesTotal = 32 << 20
	DefaultHoldTimeout       = 500 * time.Millisecond
)

// Stats are running counters. Stats() returns a snapshot that is safe to read from any
// goroutine while Run is in progress on another.
type Stats struct {
	Events, Frames, DupFrames, ResyncDrops, HpackErrs, HdrGaps, LostStreams, Truncated,
	Requests, Emitted, Partial, AuthorityMismatch, AuthRedacted, Conns int64

	// OutOfOrder counts requests dropped, never emitted, because ecapture dispatched
	// their bytes out of kernel-timestamp order (a write's chunks separated by other
	// writes, or a stream's DATA frames out of order): see order.go. LostStreams counts
	// requests dropped for other missing data. Each request is counted in exactly one of
	// Emitted, Partial, AuthorityMismatch, LostStreams and OutOfOrder.
	OutOfOrder int64

	// HdrUnknown counts emitted records that left out at least one header field the
	// HPACK decoder couldn't resolve (an indexed reference to a dynamic-table entry from
	// before a mid-connection attach or a decoder reset). It is a subset of Emitted.
	HdrUnknown int64

	// GRPCBadEnvelope counts requests dropped because their content-type started with
	// "application/grpc", had no declared content-length, and their body did not parse
	// as consecutive gRPC message envelopes consuming it exactly (see grpc.go). Each
	// such drop is also counted in LostStreams via countDrop, so it is a subset of
	// LostStreams and does not add a new term to the Emitted+Partial+AuthorityMismatch+
	// LostStreams+OutOfOrder identity.
	GRPCBadEnvelope int64

	// ChainBreaks, Anchors and WriteDrops describe the staged-anchor alignment rule for
	// HTTP/2 connections whose events carry patch 0004's Last/Seg/Prev (align.go): how
	// often a connection's write chain broke, how often it re-aligned on a write that is
	// exactly whole frames, and how many hooked writes were dropped unparsed. They count
	// writes, not requests; the requests involved are in LostStreams or OutOfOrder.
	ChainBreaks, Anchors, WriteDrops int64

	// HoldBreaks counts chain breaks at the reorder buffer's hold point (a bound exceeded,
	// or a held write timed out; a subset of ChainBreaks). HeldPeak is the most bytes the
	// buffer held at once, across the adapter.
	HoldBreaks, HeldPeak int64

	// UncountableTails counts finished connections on which a write that may have carried
	// a request was dropped after the last HEADERS frame parsed (by write order): requests
	// whose header block was in it left no stream id behind, so no counter sees them, and
	// the identity Emitted+Partial+AuthorityMismatch+LostStreams+OutOfOrder can then fall
	// short of the requests sent. It can over-report (the write may have held body data
	// only, already counted).
	UncountableTails int64

	// ExtConns counts connections handled by a registered Decoder (decoder.go). Their
	// records are in none of the HTTP counters above (not even Emitted, so the HTTP
	// identity is unaffected); the decoders' own counters, summed over those
	// connections, are ExtRequests, ExtEmitted, ExtPartial and ExtLost, with their own
	// separate identity ExtEmitted + ExtPartial + ExtLost == ExtRequests. They are kept current after
	// every call into a decoder, so a snapshot includes live connections.
	ExtConns, ExtRequests, ExtEmitted, ExtPartial, ExtLost int64
}

// Adapter reassembles ecapture events into request records. It is driven by one
// goroutine calling Run (or HandleLine); Stats may be called concurrently from
// another.
type Adapter struct {
	cfg    Config
	out    sink.Sink
	now    func() time.Time
	newID  func() [12]byte
	source string
	strip  map[string]struct{} // MergeStripHeaders(cfg.StripHeaders), lowercased
	pin    protoPin            // cfg.Protocols, resolved (decoder.go)

	conns     map[string]*conn // owned by the Run/HandleLine goroutine only
	lastSweep time.Time        // owned by the Run/HandleLine goroutine only
	h1Warned  bool             // Config.Warn already told about HTTP/1.1

	// unsupWarned: kind and sink error already warned about by emitExt (decoder.go).
	unsupWarned map[string]bool

	// The reorder buffer (align.go), owned by the Run/HandleLine goroutine only: its
	// bounds, the bytes held across all connections, their peak, and when expireHeld
	// last scanned.
	holdLim      holdLimits
	heldTotal    int
	heldPeak     int64
	lastHoldScan time.Time

	mu    sync.Mutex
	stats Stats
}

// New creates an Adapter that writes each finished request to out as a goreplay
// record, with one out.Write call per record.
func New(cfg Config, out io.Writer) *Adapter {
	return NewWithSink(cfg, sink.WriterSink(out, sink.Gor{}))
}

// NewWithSink creates an Adapter that hands each finished request to s. The caller
// owns s: the Adapter never closes it. It panics if cfg.Validate fails (an unknown
// Config.Protocols value).
func NewWithSink(cfg Config, s sink.Sink) *Adapter {
	if err := cfg.Validate(); err != nil {
		panic("adapter: NewWithSink: " + err.Error())
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	newID := cfg.IDFunc
	if newID == nil {
		newID = randID
	}
	source := cfg.Source
	if source == "" {
		source = "tls"
	}
	strip := map[string]struct{}{}
	for _, name := range MergeStripHeaders(cfg.StripHeaders) {
		strip[name] = struct{}{}
	}
	return &Adapter{
		cfg:     cfg,
		out:     s,
		now:     now,
		newID:   newID,
		source:  source,
		strip:   strip,
		pin:     resolveProtocols(cfg.Protocols),
		conns:   map[string]*conn{},
		holdLim: newHoldLimits(cfg),
	}
}

// Stats returns a snapshot of the running counters. Safe to call from another
// goroutine while Run is in progress.
func (a *Adapter) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

func (a *Adapter) addStat(f func(*Stats)) {
	a.mu.Lock()
	f(&a.stats)
	a.mu.Unlock()
}

// Run reads ecapture JSONL lines from r until EOF, calling HandleLine for each.
func (a *Adapter) Run(r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		if err := a.HandleLine(sc.Bytes()); err != nil {
			return err
		}
	}
	// ecapture closed its output: count what was still in flight, so the final stats
	// account for every request seen.
	if err := a.finish(); err != nil {
		return err
	}
	return sc.Err()
}

// Finish counts every request still in flight on every connection as never to be
// emitted, so the final stats account for every request seen: the input has ended.
// First, writes still in the reorder buffer (align.go) are decided as if they had timed
// out, which may emit records. Run calls it at EOF; a caller driving HandleChunk
// directly (the plain source) must call it once its input ends, from the same goroutine.
func (a *Adapter) Finish() {
	_ = a.finish() // an output error: Run reports it; other callers see it on their sink
}

func (a *Adapter) finish() error {
	var first error
	for id, c := range a.conns {
		if err := a.drainHeld(c); err != nil && first == nil {
			first = err
		}
		if err := a.flushExt(c); err != nil && first == nil {
			first = err
		}
		a.finishConn(c)
		delete(a.conns, id)
	}
	return first
}

// HandleLine processes one ecapture JSONL line. Event lines are reassembled into
// requests; other lines are routed to Config.LogFunc when they warrant it (see its
// doc comment) and otherwise ignored.
func (a *Adapter) HandleLine(line []byte) error {
	a.maybeSweepIdleConns()
	var disc logTypeOnly
	if err := json.Unmarshal(line, &disc); err != nil {
		return nil // not JSON (e.g. a blank line); ignore
	}
	switch disc.LogType {
	case "LOG_TYPE_EVENT":
		return a.handleEvent(line)
	case "LOG_TYPE_PROCESS_LOG":
		return a.handleProcessLog(line)
	}
	return nil
}

// maybeSweepIdleConns evicts connections that have seen no event for
// connIdleTimeout, so a quiet/gone connection doesn't sit in a.conns forever (ecapture
// events carry no close signal). It no-ops unless at least sweepIdleInterval has
// passed since the last sweep.
func (a *Adapter) maybeSweepIdleConns() {
	now := a.now()
	if now.Sub(a.lastSweep) < sweepIdleInterval {
		return
	}
	a.lastSweep = now
	for uuid, c := range a.conns {
		if now.Sub(c.lastSeen) >= connIdleTimeout {
			_ = a.drainHeld(c) // nothing is held for 5 minutes in practice (HoldTimeout)
			_ = a.flushExt(c)  // a sink error: as drainHeld's, surfaces on the sink
			a.finishConn(c)
			delete(a.conns, uuid)
		}
	}
}

func (a *Adapter) handleProcessLog(line []byte) error {
	var pl ecaptureProcessLog
	if err := json.Unmarshal(line, &pl); err != nil {
		return nil
	}
	var body ecaptureLogBody
	if err := json.Unmarshal([]byte(pl.RunLog), &body); err != nil {
		return nil
	}
	if strings.Contains(body.Message, perfSamplesLostMsg) {
		if err := a.taintAllConns(); err != nil {
			return err
		}
	}
	if a.cfg.LogFunc == nil {
		return nil
	}
	level := strings.ToLower(body.Level)
	if level == "warn" || level == "error" || strings.Contains(body.Message, "dst filter") ||
		strings.HasPrefix(body.Message, tcpHookLogPrefix) || strings.HasPrefix(body.Message, tcpWarningLogPrefix) {
		a.cfg.LogFunc(body.Level, body.Message, logFields([]byte(pl.RunLog)))
	}
	return nil
}

// tcpHookLogPrefix and tcpWarningLogPrefix start the tcp module's info-level lines on
// its hook route (the route attached, and the kretprobe return-slot warning on the
// kprobe route). Not its fexit-fallback line, whose error field is the whole verifier
// log; the WARNING's Reason carries its first line.
const (
	tcpHookLogPrefix    = "tcp module: hooks="
	tcpWarningLogPrefix = "tcp module: WARNING:"
)

// perfSamplesLostMsg is (part of) the warning ecapture v2.12.0 logs when a per-CPU perf
// ring overflowed and samples were dropped (internal/probe/base/base_probe.go).
const perfSamplesLostMsg = "samples lost"

// errNoTS is returned (Config.RequireTS) for a write event without patch 0003's TS.
var errNoTS = errors.New("ecapture events lack TS: needs patch 0003")

// errNoWriteSeq is returned (Config.RequireTS) for a write event without patch 0004's
// Last, Seg and Prev fields (see Chunk.LastOfWrite, Chunk.Seg and Chunk.PrevTS).
var errNoWriteSeq = errors.New("ecapture events lack Last/Seg/Prev: needs patch 0004")

// h1ExperimentalWarning goes to Config.Warn on the first HTTP/1.1 connection: its
// reassembly can't re-sequence a request's writes delivered out of order (planned:
// use patch 0004's per-connection write sequence, Prev, for HTTP/1.1 too).
const h1ExperimentalWarning = "HTTP/1.1 capture is experimental: under CPU throttling request bodies may be wrong"

// handleEvent parses one ecapture event: the JSONL envelope, the direction filter
// (Config.Direction; chunkDirection) and the dst-port filter, the base64 payload, and
// ecapture's text preamble (TS and truncation), then hands the resulting bytes, with
// their Chunk direction, to HandleChunk -- the source-neutral engine entry point that
// tcap-decode --from raw (legacy gor dumps) also feeds. Config.RequireTS is checked here, not in
// HandleChunk: it is specifically about whether this ecapture build has patch 0003, not
// about Chunks in general (a Chunk with HasTS false bypasses TS-ordering admission
// unconditionally, as today's no-TS path does).
func (a *Adapter) handleEvent(line []byte) error {
	var ev ecaptureEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		return nil
	}
	t := ev.EventPayload.Text
	dir, request, ok := a.chunkDirection(t.Direction)
	if !ok || (a.cfg.DstPort != 0 && t.DstPort != a.cfg.DstPort) {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(t.Payload)
	if err != nil {
		return nil
	}
	ts, hasTS := preambleTS(raw)
	if !hasTS && a.cfg.RequireTS {
		return errNoTS
	}
	last, hasLast := preambleLast(raw)
	prev, hasPrev := preamblePrev(raw)
	seg, hasSeg := preambleSeg(raw)
	if (!hasLast || !hasPrev || !hasSeg) && a.cfg.RequireTS {
		return errNoWriteSeq
	}
	data, _, truncated := splitPreamble(raw)
	a.addStat(func(s *Stats) { s.Events++ })

	return a.HandleChunk(Chunk{
		Conn:           t.UUID,
		TS:             ts,
		HasTS:          hasTS,
		Data:           data,
		Truncated:      truncated,
		LastOfWrite:    last,
		HasLastOfWrite: hasLast,
		PrevTS:         prev,
		HasPrevTS:      hasPrev,
		Seg:            seg,
		HasSeg:         hasSeg,
		Direction:      dir,
		request:        request,
	})
}

// Config.Direction's values (see there); "" means DirectionWrite.
const (
	DirectionWrite    = "write"
	DirectionRead     = "read"
	DirectionBoth     = "both"
	DirectionRequests = "requests"
)

// chunkDirection maps an ecapture event's JSON direction ("write" or "read") to the
// Chunk direction it is handled as under Config.Direction, and whether a DirRead chunk
// is nevertheless a request stream (Chunk.request, "requests" mode); ok is false when
// the event is not taken at all.
func (a *Adapter) chunkDirection(event string) (dir Direction, request, ok bool) {
	switch a.cfg.Direction {
	case DirectionRead:
		// Inbound capture: the reads are the request stream.
		return DirWrite, false, event == "read"
	case DirectionBoth, DirectionRequests:
		req := a.cfg.Direction == DirectionRequests
		switch event {
		case "write":
			return DirWrite, false, true
		case "read":
			return DirRead, req, true
		}
		return DirWrite, false, false
	default: // "", DirectionWrite
		return DirWrite, false, event == "write"
	}
}

// emit renders one finished HTTP/2 stream as a request record, extracting the
// stream's pseudo-headers/body into the protocol-agnostic requestParts shape and
// handing off to render (shared with the HTTP/1.1 path in h1conn.go) for the actual
// guard/strip/write logic.
func (a *Adapter) emit(c *conn, sid uint32) error {
	s := c.streams[sid]
	delete(c.streams, sid)
	if s == nil {
		return nil
	}

	var method, path, authority string
	var hdrs []hpack.HeaderField
	hdrUnknown := false
	for _, f := range s.headers {
		switch {
		case h2.IsUnknown(f):
			// unresolved dynamic-table reference (mid-connection attach); can't forward it.
			hdrUnknown = true
		case f.Name == ":method":
			method = f.Value
		case f.Name == ":path":
			path = f.Value
		case f.Name == ":authority":
			authority = f.Value
		case strings.HasPrefix(f.Name, ":"):
			// other pseudo-headers (:scheme, ...): not part of an HTTP/1.1 request line.
		default:
			// Includes a literal strip-list (e.g. "authorization") or "content-length"
			// field, if present; render strips those (shared with the HTTP/1.1 path).
			hdrs = append(hdrs, f)
		}
	}

	return a.render(requestParts{
		proto:      "h2",
		conn:       c.id,
		stream:     sid,
		started:    s.started,
		truncated:  s.truncated,
		outOfOrder: s.ooo,
		multiWrite: s.dataWrites > 1,
		method:     method,
		path:       path,
		authority:  authority,
		headers:    hdrs,
		hdrUnknown: hdrUnknown,
		body:       s.body,
	})
}

// requestParts is the protocol-agnostic input to render: everything needed to render
// one HTTP/1.1 request record, after HTTP/2-stream (emit, above) or HTTP/1.1-connection
// (h1conn.go) parsing extracted it. headers excludes pseudo-headers and the
// authority/Host header (carried separately in authority); render itself strips the
// strip-list headers (Adapter.strip) and "content-length" from headers, since both
// protocols need that handling and one shared path avoids two copies of it drifting
// apart.
type requestParts struct {
	proto      string // "h2" or "h1"
	conn       string // the connection's Chunk.Conn key
	stream     uint32 // HTTP/2 stream id; 0 for HTTP/1.1
	started    time.Time
	truncated  bool
	outOfOrder bool // why truncated (see stream.ooo)
	multiWrite bool // HTTP/2 body assembled from more than one DATA write (TS-bearing events)
	method     string
	path       string
	authority  string // :authority (HTTP/2) or Host (HTTP/1.1), port included
	headers    []hpack.HeaderField
	hdrUnknown bool // at least one undecodable header field was left out of headers
	body       []byte
}

// authorityAllowed reports whether host (an authority with its port already stripped)
// passes the authority guard: it equals DstHost or any AllowAuthorities entry,
// case-insensitively. The caller only asks when DstHost is set.
func (a *Adapter) authorityAllowed(host string) bool {
	if strings.EqualFold(host, a.cfg.DstHost) {
		return true
	}
	for _, name := range a.cfg.AllowAuthorities {
		if strings.EqualFold(host, name) {
			return true
		}
	}
	return false
}

// render turns one finished request into a record.Request and writes it to the sink,
// or drops it (truncated / partial / authority mismatch) per the package rules. The
// strip-list headers (DefaultStripHeaders plus Config.StripHeaders) are removed here,
// before the Request exists, so no sink or encoder ever sees them. Shared by the HTTP/2 stream path (emit) and the HTTP/1.1
// connection path (parseH1 in h1conn.go).
func (a *Adapter) render(p requestParts) error {
	a.addStat(func(st *Stats) { st.Requests++ })
	if p.truncated {
		// Built from a truncated event, or from data ecapture lost or dispatched out of
		// order.
		a.countDrop(p.truncated && p.outOfOrder)
		return nil
	}

	if p.method == "" || p.path == "" {
		a.addStat(func(st *Stats) { st.Partial++ })
		return nil
	}

	if declared, ok := declaredContentLength(p); ok {
		if declared != len(p.body) {
			// A body frame is missing (e.g. a request's last DATA frame was dispatched
			// before an earlier one): never re-label it with a recomputed Content-Length.
			a.countDrop(false)
			return nil
		}
	} else if isGRPCContentType(p.headers) {
		// gRPC never sends content-length (its own length framing lives in the
		// envelope), so a gRPC body can't be checked against a declared length. Accept
		// it only if it parses as consecutive gRPC envelopes that consume it exactly;
		// a body that doesn't (regardless of how many DATA writes it came from) is
		// dropped rather than forwarded possibly corrupt.
		if !validGRPCEnvelopes(p.body) {
			a.addStat(func(st *Stats) { st.GRPCBadEnvelope++ })
			a.countDrop(false)
			return nil
		}
	} else if p.multiWrite {
		// Without a content-length, a non-gRPC body from several DATA writes can't be
		// checked for a missing frame, so it is dropped too.
		a.countDrop(false)
		return nil
	}

	if p.authority != "" && a.cfg.DstHost != "" {
		host := p.authority
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			host = host[:i]
		}
		if !a.authorityAllowed(host) {
			a.addStat(func(st *Stats) { st.AuthorityMismatch++ })
			return nil
		}
	}

	var hdrs []record.Header
	authRedacted := false
	for _, f := range p.headers {
		name := strings.ToLower(f.Name)
		// Credential headers: a.strip is DefaultStripHeaders (authorization,
		// proxy-authorization, x-amz-security-token) plus Config.StripHeaders. Never
		// forwarded; the replayer injects its own. One AuthRedacted per request.
		if _, ok := a.strip[name]; ok {
			authRedacted = true
			continue
		}
		switch name {
		case "content-length", "transfer-encoding":
			// content-length is recomputed from the reassembled body by the encoder;
			// transfer-encoding never survives reassembly (the body is already whole).
		default:
			hdrs = append(hdrs, record.Header{Name: f.Name, Value: f.Value})
		}
	}
	if authRedacted {
		a.addStat(func(st *Stats) { st.AuthRedacted++ })
	}

	r := record.Request{
		Common: record.Common{
			ID:      a.newID(),
			Started: p.started,
			Source:  a.source,
			Proto:   p.proto,
			Conn:    p.conn,
		},
		Stream:     p.stream,
		Method:     p.method,
		Path:       p.path,
		Authority:  p.authority,
		Headers:    hdrs,
		Body:       p.body,
		HdrUnknown: p.hdrUnknown,
	}
	if err := a.emitRecord(&r); err != nil {
		return err
	}
	if p.hdrUnknown {
		a.addStat(func(st *Stats) { st.HdrUnknown++ })
	}
	return nil
}

// emitRecord writes one finished HTTP record (from render, after its credential strip)
// to the sink and counts it in Stats.Emitted.
func (a *Adapter) emitRecord(r record.Record) error {
	if err := a.writeRecord(r); err != nil {
		return err
	}
	a.addStat(func(st *Stats) { st.Emitted++ })
	return nil
}

// writeRecord is the sink write every record takes: HTTP (emitRecord) and a registered
// Decoder's (emitExt, which counts nothing here: the decoder's own Stats().Emitted
// becomes Stats.ExtEmitted, so Stats.Emitted stays HTTP-only).
func (a *Adapter) writeRecord(r record.Record) error {
	return a.out.Write(context.Background(), r)
}

// declaredContentLength returns the request's own content-length header value; ok is
// false when there is none, it doesn't parse, or a transfer-encoding makes it
// meaningless.
func declaredContentLength(p requestParts) (n int, ok bool) {
	declared := -1
	for _, f := range p.headers {
		switch strings.ToLower(f.Name) {
		case "transfer-encoding":
			return 0, false
		case "content-length":
			v, err := strconv.Atoi(strings.TrimSpace(f.Value))
			if err != nil {
				return 0, false
			}
			declared = v
		}
	}
	return declared, declared >= 0
}

func randID() [12]byte {
	var id [12]byte
	rand.Read(id[:])
	return id
}
