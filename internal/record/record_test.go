package record_test

import (
	"testing"

	"github.com/sumanthkumarc/traffic-capture/internal/record"
)

// TestRequestImplementsRecord: *Request is a Record of kind "http", and Meta returns
// its own embedded Common, not a copy.
func TestRequestImplementsRecord(t *testing.T) {
	var _ record.Record = (*record.Request)(nil)

	r := &record.Request{}
	if got := r.Kind(); got != "http" {
		t.Errorf("Kind() = %q, want %q", got, "http")
	}
	if r.Meta() != &r.Common {
		t.Error("Meta() does not return the embedded Common")
	}
	r.Meta().Conn = "c1"
	if r.Conn != "c1" {
		t.Errorf("a write through Meta() did not reach the Request: Conn = %q", r.Conn)
	}
}
