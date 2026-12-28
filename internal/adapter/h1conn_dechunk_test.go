package adapter

import "testing"

func TestDechunkHugeChunkSizeIsMalformed(t *testing.T) {
	for _, size := range []string{"ffffffffffffffff", "7fffffffffffffff", "1000001"} {
		buf := []byte("1\r\na\r\n" + size + "\r\nxx\r\n")
		if _, _, st := dechunk(buf); st != h1Malformed {
			t.Errorf("chunk size %s after a first chunk: status %v, want h1Malformed", size, st)
		}
	}
}

func TestDechunkOK(t *testing.T) {
	body, n, st := dechunk([]byte("3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"))
	if st != h1OK || string(body) != "abcde" || n != 20 {
		t.Fatalf("got body=%q consumed=%d status=%v", body, n, st)
	}
}
