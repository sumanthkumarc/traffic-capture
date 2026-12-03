package adapter

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// ecaptureMaxChunk is the most payload ecapture puts in one event
// (MAX_DATA_SIZE_OPENSSL in its gotls eBPF program): a larger hooked write arrives as
// consecutive events of exactly this size followed by the remainder, all carrying the
// same TS.
const ecaptureMaxChunk = 16384

// logTypeOnly extracts just the discriminator field of an ecapture JSONL line, so a
// line can be routed without committing to one full shape.
type logTypeOnly struct {
	LogType string `json:"log_type"`
}

// ecaptureEvent mirrors one `log_type":"LOG_TYPE_EVENT"` line emitted by
// `ecapture gotls --text-source hook`.
type ecaptureEvent struct {
	LogType      string `json:"log_type"`
	EventPayload struct {
		Text struct {
			UUID      string `json:"uuid"` // stable per connection+direction
			DstIP     string `json:"dst_ip"`
			DstPort   int    `json:"dst_port"`
			Pid       string `json:"pid"`
			Direction string `json:"direction"` // "write" (client->server) or "read"
			Payload   string `json:"payload"`   // base64 of ecapture's text preamble + raw bytes
		} `json:"text"`
	} `json:"event_payload"`
}

// ecaptureProcessLog mirrors one `log_type":"LOG_TYPE_PROCESS_LOG"` line. run_log is
// itself a JSON object, carried as a string.
type ecaptureProcessLog struct {
	LogType string `json:"log_type"`
	RunLog  string `json:"run_log"`
}

// ecaptureLogBody is the JSON object inside ecaptureProcessLog.RunLog.
type ecaptureLogBody struct {
	Level   string `json:"level"`
	Message string `json:"message"`
}

// LogField is one extra zerolog field of an ecapture process log (e.g. "host" and "ip"
// on "dst filter added"), passed to Config.LogFunc.
type LogField struct {
	Key, Value string
}

// logFields returns runLog's zerolog fields other than level, message and time, sorted
// by key. String values are unquoted; any other JSON value is kept as written.
func logFields(runLog []byte) []LogField {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(runLog, &m); err != nil {
		return nil
	}
	var fields []LogField
	for k, raw := range m {
		switch k {
		case "level", "message", "time":
			continue
		}
		v := string(raw)
		var str string
		if json.Unmarshal(raw, &str) == nil {
			v = str
		}
		fields = append(fields, LogField{Key: k, Value: v})
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].Key < fields[j].Key })
	return fields
}

// splitPreamble strips ecapture's "PID:..., Len:N\nData:\n" text preamble, returning
// the remaining bytes, the declared length (0 if absent or unparsable), and whether
// that declared length exceeds the actual data length (the event was truncated).
func splitPreamble(raw []byte) (data []byte, declaredLen int, truncated bool) {
	i := bytes.Index(raw, []byte("\nData:\n"))
	if i < 0 {
		return raw, 0, false
	}
	pre, rest := string(raw[:i]), raw[i+len("\nData:\n"):]
	if j := strings.LastIndex(pre, "Len:"); j >= 0 {
		if n, err := strconv.Atoi(strings.TrimSpace(pre[j+4:])); err == nil {
			declaredLen = n
			truncated = n > len(rest)
		}
	}
	return []byte(rest), declaredLen, truncated
}

// preambleTS returns the "TS:<ns>" field that ecapture patch 0003 adds to the text
// preamble (the hooked write's bpf_ktime_get_ns; every chunk of one write carries the
// same value). ok is false for events without it (an unpatched ecapture, or the
// recorded test fixtures), which keeps the pre-0003 behaviour.
func preambleTS(raw []byte) (ts uint64, ok bool) {
	i := bytes.Index(raw, []byte("\nData:\n"))
	if i < 0 {
		return 0, false
	}
	pre := raw[:i]
	j := bytes.LastIndex(pre, []byte(", TS:"))
	if j < 0 {
		return 0, false
	}
	rest := pre[j+len(", TS:"):]
	k := bytes.IndexByte(rest, ',')
	if k < 0 {
		return 0, false
	}
	ts, err := strconv.ParseUint(string(rest[:k]), 10, 64)
	return ts, err == nil
}

// preambleLast returns the "Last:<0|1>" field of ecapture's text preamble: 1 on the
// event whose chunk ends its hooked write, 0 on a chunk more of the same write follows.
// It is what tells a write whose length is an exact multiple of ecaptureMaxChunk (its
// last chunk is full-size) apart from one whose next chunk has not arrived yet. ok is
// false for events without it (an older ecapture, or the recorded test fixtures): the
// caller then falls back to "a full-size chunk may be followed by more".
func preambleLast(raw []byte) (last bool, ok bool) {
	i := bytes.Index(raw, []byte("\nData:\n"))
	if i < 0 {
		return false, false
	}
	pre := raw[:i]
	j := bytes.LastIndex(pre, []byte(", Last:"))
	if j < 0 {
		return false, false
	}
	rest := pre[j+len(", Last:"):]
	if k := bytes.IndexByte(rest, ','); k >= 0 {
		rest = rest[:k]
	}
	switch string(rest) {
	case "1":
		return true, true
	case "0":
		return false, true
	}
	return false, false
}

// preamblePrev returns the "Prev:<ns>" field of ecapture's text preamble: the TS of
// the previous hooked write on the same connection (0 for its first, or when ecapture
// no longer remembers it). Writes on one connection are serialized, so an event whose
// Prev is the TS of the last admitted write is its direct successor in the connection's
// byte stream. ok is false for events without it.
func preamblePrev(raw []byte) (prev uint64, ok bool) {
	i := bytes.Index(raw, []byte("\nData:\n"))
	if i < 0 {
		return 0, false
	}
	pre := raw[:i]
	j := bytes.LastIndex(pre, []byte(", Prev:"))
	if j < 0 {
		return 0, false
	}
	rest := pre[j+len(", Prev:"):]
	if k := bytes.IndexByte(rest, ','); k >= 0 {
		rest = rest[:k]
	}
	prev, err := strconv.ParseUint(string(rest), 10, 64)
	return prev, err == nil
}

// preambleSeg returns the "Seg:<n>" field of ecapture's text preamble: the index of
// the event's chunk within its hooked write (0 for the first). ok is false for events
// without it.
func preambleSeg(raw []byte) (seg int, ok bool) {
	i := bytes.Index(raw, []byte("\nData:\n"))
	if i < 0 {
		return 0, false
	}
	pre := raw[:i]
	j := bytes.LastIndex(pre, []byte(", Seg:"))
	if j < 0 {
		return 0, false
	}
	rest := pre[j+len(", Seg:"):]
	if k := bytes.IndexByte(rest, ','); k >= 0 {
		rest = rest[:k]
	}
	seg, err := strconv.Atoi(string(rest))
	return seg, err == nil && seg >= 0
}
