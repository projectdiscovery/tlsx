package ctlogs

import (
	"testing"
	"time"
)

// Reproduces the zero-value Backoff returning 0 on dev.
func TestReproZeroValueBackoff(t *testing.T) {
	var b Backoff
	for i := 0; i < 3; i++ {
		if d := b.Next(); d <= 0 {
			t.Fatalf("zero-value Next() #%d = %v, want a positive wait", i+1, d)
		}
	}
	_ = time.Second
}
