package adapter

import (
	"strings"
	"testing"
)

// Protocols = ["h2"] pins the built-in HTTP/2 path: detectProto is skipped, so bytes it
// would reject (here, less than a frame header) go straight to parseFrames.
func TestPinnedH2SkipsDetect(t *testing.T) {
	a := NewWithSink(Config{Protocols: []string{"h2"}}, &captureSink{})
	if err := a.HandleChunk(Chunk{Conn: "pin-h2", Data: []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	c := a.conns["pin-h2"]
	if c == nil || c.proto != protoH2 {
		t.Fatalf("conn proto = %v, want protoH2", c)
	}
	if string(c.buf) != "hello" {
		t.Errorf("c.buf = %q, want %q (held by parseFrames for the rest of the frame header)", c.buf, "hello")
	}
	if st := a.Stats(); st.ResyncDrops != 0 {
		t.Errorf("ResyncDrops %d, want 0", st.ResyncDrops)
	}

	// The same chunk unpinned is today's undecidable drop.
	b := NewWithSink(Config{}, &captureSink{})
	if err := b.HandleChunk(Chunk{Conn: "auto", Data: []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	if st := b.Stats(); st.ResyncDrops != 1 {
		t.Errorf("auto: ResyncDrops %d, want 1", st.ResyncDrops)
	}
}

// Config.Validate accepts auto, h1, h2 and one registered name, and names the known
// values otherwise.
func TestConfigValidateProtocols(t *testing.T) {
	for _, ok := range [][]string{nil, {}, {"auto"}, {"h1"}, {"h2"}} {
		if err := (Config{Protocols: ok}).Validate(); err != nil {
			t.Errorf("Validate(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range [][]string{{"bogus"}, {"h1", "h2"}, {""}} {
		err := (Config{Protocols: bad}).Validate()
		if err == nil {
			t.Errorf("Validate(%q) = nil, want an error", bad)
			continue
		}
		for _, want := range []string{"auto", "h1", "h2"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Validate(%q) error %q does not name %q", bad, err, want)
			}
		}
	}
}
