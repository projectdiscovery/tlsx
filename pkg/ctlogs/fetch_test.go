package ctlogs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	boom "github.com/tylertreat/BoomFilters"
)

// newShortPageLog starts a fake CT log with treeSize entries that never
// returns more than pageSize entries per get-entries call, which RFC 6962
// allows.
func newShortPageLog(t *testing.T, der []byte, treeSize, pageSize uint64) *httptest.Server {
	t.Helper()
	leaf := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} // version, leaf type, timestamp, entry type
	leaf = append(leaf, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
	leaf = append(leaf, der...)
	leaf = append(leaf, 0, 0) // no extensions
	entry := map[string]string{
		"leaf_input": base64.StdEncoding.EncodeToString(leaf),
		"extra_data": base64.StdEncoding.EncodeToString([]byte{0, 0, 0}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ct/v1/get-sth", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tree_size":           treeSize,
			"timestamp":           1,
			"sha256_root_hash":    base64.StdEncoding.EncodeToString(make([]byte, 32)),
			"tree_head_signature": base64.StdEncoding.EncodeToString([]byte{4, 3, 0, 0}),
		})
	})
	mux.HandleFunc("/ct/v1/get-entries", func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.ParseUint(r.URL.Query().Get("start"), 10, 64)
		end, _ := strconv.ParseUint(r.URL.Query().Get("end"), 10, 64)
		if end >= treeSize {
			end = treeSize - 1
		}
		if end-start+1 > pageSize {
			end = start + pageSize - 1
		}
		var entries []map[string]string
		for i := start; i <= end; i++ {
			entries = append(entries, entry)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchNewEntriesShortPage(t *testing.T) {
	const treeSize, pageSize = 10, 3
	srv := newShortPageLog(t, generateCertDER(t, "example.com"), treeSize, pageSize)

	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "test log"})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	seen := map[uint64]int{}
	svc := &CTLogsService{
		deduper: boom.NewInverseBloomFilter(100),
		ctx:     context.Background(),
	}
	svc.options.Callback = func(meta EntryMeta, _ []byte, _ bool) {
		mu.Lock()
		seen[meta.Index]++
		mu.Unlock()
	}
	source := &CTLogSource{Client: client, WindowSize: 1000}

	// the log hands out 3 entries per call, so several rounds are needed
	for i := 0; i < treeSize; i++ {
		if err := svc.fetchNewEntries(source); err != nil {
			t.Fatal(err)
		}
	}

	for idx := uint64(0); idx < treeSize; idx++ {
		if seen[idx] != 1 {
			t.Errorf("entry %d seen %d times, want 1 (seen: %v)", idx, seen[idx], seen)
		}
	}
	if source.LastSize != treeSize {
		t.Errorf("LastSize = %d, want %d", source.LastSize, treeSize)
	}
}

func TestGetEntriesStopsBackoffOnCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "failing log"},
		// a backoff that never ends on its own
		WithSleepFn(func(time.Duration) { <-release }))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := client.GetEntries(ctx, 0, 1)
		done <- err
	}()

	time.Sleep(200 * time.Millisecond) // let it fail once and enter the backoff
	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error after cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("GetEntries did not return after the context was cancelled")
	}
}
