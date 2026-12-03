package sink

import (
	"testing"
	"time"
)

// SetKafkaOpenTimeout shortens the kafka driver's Open connectivity check for one
// test.
func SetKafkaOpenTimeout(t testing.TB, d time.Duration) {
	prev := kafkaOpenWait
	kafkaOpenWait = d
	t.Cleanup(func() { kafkaOpenWait = prev })
}
