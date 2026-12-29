package ctlogs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	boom "github.com/tylertreat/BoomFilters"
)

// A log that answers a wide range with a body past the bound would be asked for
// the same range on every poll: the window has to shrink until the reply fits,
// and the stream has to move on.
func TestFetchNewEntriesShrinksTheWindowPastTheBodyBound(t *testing.T) {
	const bound = 2048
	raw := make([]map[string]string, 4)
	for i := range raw {
		raw[i] = makeX509LeafEntry(generateCertDER(t, "host.example.com"))
	}
	treeSize := uint64(len(raw))

	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/ct/v1/get-sth", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tree_size":           treeSize,
			"timestamp":           1,
			"sha256_root_hash":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"tree_head_signature": "BAMAAA==",
		})
	})
	mux.HandleFunc("/ct/v1/get-entries", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		start, _ := strconv.ParseUint(r.URL.Query().Get("start"), 10, 64)
		end, _ := strconv.ParseUint(r.URL.Query().Get("end"), 10, 64)
		if end > start {
			// a wide range answers with more than the bound allows
			_, _ = w.Write([]byte(`{"entries":[`))
			for i := 0; i < 8; i++ {
				_, _ = w.Write([]byte(`{"leaf_input":"`))
				_, _ = w.Write([]byte(padding(bound)))
				_, _ = w.Write([]byte(`"}`))
			}
			return
		}
		if start >= treeSize {
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": []map[string]string{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": raw[start : start+1]})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	svc := &CTLogsService{
		deduper: boom.NewInverseBloomFilter(100),
		ctx:     context.Background(),
	}
	svc.options.MaxResponseBytes = bound
	var delivered atomic.Int32
	svc.options.Callback = func(EntryMeta, []byte, bool) { delivered.Add(1) }

	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "bounded log"},
		WithHTTPClient(newServiceHTTPClient(svc.options)),
		WithSleepFn(func(time.Duration) {}))
	if err != nil {
		t.Fatal(err)
	}
	source := &CTLogSource{Client: client, WindowSize: 100}

	for i := 0; i < 20 && source.LastSize < treeSize; i++ {
		if err := svc.fetchNewEntries(source); err != nil {
			t.Fatalf("fetchNewEntries returned error: %v", err)
		}
	}

	if source.LastSize != treeSize {
		t.Fatalf("LastSize = %d, want %d: the stream did not advance past the bound", source.LastSize, treeSize)
	}
	if got := delivered.Load(); got != int32(treeSize) {
		t.Errorf("delivered %d entries, want %d", got, treeSize)
	}
	if calls.Load() < int32(treeSize) {
		t.Errorf("get-entries calls = %d, want at least one per entry", calls.Load())
	}
}

func padding(n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = 'A'
	}
	return string(out)
}
