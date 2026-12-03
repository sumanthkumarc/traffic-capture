package grpcdecode

import (
	"bufio"
	"bytes"
	"io"
	"sort"
	"strconv"

	"github.com/sumanthkumarc/traffic-capture/internal/adapter"
)

// legacyRawSeparator is gor's record terminator: the payload's own trailing newline,
// then a line of exactly these three emoji. It equals sink.GorPayloadSeparator
// (TestLegacyRawSeparatorMatchesSink); it is a local copy so this file depends on
// nothing but the adapter.
const legacyRawSeparator = "\n🐵🙈🙉\n"

// legacyRawChunks exists only for legacy gor binary dumps (tcap-decode --from raw) and may be removed once no such dumps remain.
//
// It parses a dump of gor binary-mode records -- "<type> <24-hex id> <ts> <latency>\n"
// + raw TCP payload + legacyRawSeparator -- into adapter Chunks: type '1' (request)
// records only, keyed by the id's first 16 hex characters (gor's connection id; the
// last 8 are the per-request TCP Ack), sorted stably by the meta timestamp, so every
// connection's records reach the adapter in timestamp order whatever order gor wrote
// them in (its binary mode can dispatch two records of one connection swapped).
// A record boundary is only ever a whole separator line, so a payload's own newlines
// are kept. Other record types, records with a malformed meta line and bytes after
// the last separator are skipped.
func legacyRawChunks(r io.Reader) ([]adapter.Chunk, error) {
	sepLine := []byte(legacyRawSeparator[1:])
	br := bufio.NewReader(r)
	var chunks []adapter.Chunk
	var buf bytes.Buffer
	for {
		line, err := br.ReadBytes('\n')
		if bytes.Equal(line, sepLine) {
			rec := buf.Bytes()
			if len(rec) > 0 {
				rec = rec[:len(rec)-1] // the newline before the emoji belongs to the separator
			}
			if ch, ok := legacyRawChunk(rec); ok {
				chunks = append(chunks, ch)
			}
			buf.Reset()
		} else {
			buf.Write(line)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.SliceStable(chunks, func(i, j int) bool { return chunks[i].TS < chunks[j].TS })
	return chunks, nil
}

// legacyRawChunk parses one record (meta line + payload, separator stripped); ok is
// false for a non-request record or a meta line that is not exactly
// "<1 byte> <24 chars> <uint> <latency>".
func legacyRawChunk(rec []byte) (adapter.Chunk, bool) {
	i := bytes.IndexByte(rec, '\n')
	if i < 0 {
		return adapter.Chunk{}, false
	}
	fields := bytes.Split(rec[:i], []byte{' '})
	if len(fields) != 4 || len(fields[0]) != 1 || fields[0][0] != '1' || len(fields[1]) != 24 {
		return adapter.Chunk{}, false
	}
	ts, err := strconv.ParseUint(string(fields[2]), 10, 64)
	if err != nil {
		return adapter.Chunk{}, false
	}
	return adapter.Chunk{Conn: string(fields[1][:16]), TS: ts, Data: append([]byte(nil), rec[i+1:]...)}, true
}
