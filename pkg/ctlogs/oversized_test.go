package ctlogs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestGetEntriesOversizedResponseIsNotRetried covers the no-retry path for a
// response past the bound: the same range cannot come back smaller, so the
// fetch must stop after the first request instead of backing off and asking
// again. It also pins the error identity through the json client's wrapper,
// which errors.Is in GetEntries depends on.
func TestGetEntriesOversizedResponseIsNotRetried(t *testing.T) {
	entry := makeX509LeafEntry(generateCertDER(t, "example.com"))

	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		entries := make([]map[string]string, 0, 64)
		for i := 0; i < 64; i++ {
			entries = append(entries, entry)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
	}))
	defer srv.Close()

	options := defaultServiceOptions()
	WithMaxResponseBytes(1024)(&options)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	retries := make(chan time.Duration, 4)
	client, err := NewCTLogClient(
		CTLogInfo{URL: srv.URL, Description: "test log"},
		WithHTTPClient(newServiceHTTPClient(options)),
		WithSleepFn(func(d time.Duration) {
			select {
			case retries <- d:
			default:
			}
			// stop the loop at the first retry, so a missing no-retry path
			// fails the assertions instead of spinning until the test timeout
			cancel()
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.GetEntries(ctx, 0, 63)
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("error %v is not errBodyTooLarge, so the fetch would be retried", err)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("the log was asked %d times, want 1", got)
	}
	select {
	case d := <-retries:
		t.Errorf("the fetch backed off for %s before giving up", d)
	default:
	}
}
