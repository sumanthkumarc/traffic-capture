package sink

import "testing"

// TestKafkaRedactLongestFirst: a password that starts with the username is still
// redacted whole.
func TestKafkaRedactLongestFirst(t *testing.T) {
	got := redact("auth dummy dummy-not-a-secret", "dummy", "dummy-not-a-secret", "")
	if got != "auth [redacted] [redacted]" {
		t.Fatalf("redact = %q", got)
	}
}
