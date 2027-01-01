package ctlogs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/jsonclient"
	x509ct "github.com/google/certificate-transparency-go/x509"
	boom "github.com/tylertreat/BoomFilters"
)

func makeX509LeafEntry(der []byte) map[string]string {
	leaf := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} // version, leaf type, timestamp, entry type
	leaf = append(leaf, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
	leaf = append(leaf, der...)
	leaf = append(leaf, 0, 0) // no extensions
	return map[string]string{
		"leaf_input": base64.StdEncoding.EncodeToString(leaf),
		"extra_data": base64.StdEncoding.EncodeToString([]byte{0, 0, 0}),
	}
}

// newShortPageLog starts a fake CT log with treeSize entries that never
// returns more than pageSize entries per get-entries call, which RFC 6962
// allows.
func newShortPageLog(t *testing.T, der []byte, treeSize, pageSize uint64) *httptest.Server {
	t.Helper()
	entry := makeX509LeafEntry(der)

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
		entries := []map[string]string{}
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

// A busy log grows by more than one page between two polls. One poll has to
// read all of it, otherwise the stream falls further behind with every poll.
func TestFetchNewEntriesReachesTreeSize(t *testing.T) {
	const treeSize, pageSize = 1000, 256
	srv := newShortPageLog(t, generateCertDER(t, "example.com"), treeSize, pageSize)
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "busy log"})
	if err != nil {
		t.Fatal(err)
	}

	var indices []uint64
	svc := &CTLogsService{
		deduper: boom.NewInverseBloomFilter(100),
		ctx:     context.Background(),
	}
	svc.options.Callback = func(meta EntryMeta, _ []byte, _ bool) {
		indices = append(indices, meta.Index)
	}
	source := &CTLogSource{Client: client, WindowSize: 300}

	if err := svc.fetchNewEntries(source); err != nil {
		t.Fatal(err)
	}
	if source.LastSize != treeSize {
		t.Errorf("LastSize = %d after one poll, want %d", source.LastSize, treeSize)
	}
	if len(indices) != treeSize {
		t.Fatalf("delivered %d entries, want %d", len(indices), treeSize)
	}
	for i, index := range indices {
		if index != uint64(i) {
			t.Fatalf("entry %d has index %d, want every entry once and in order", i, index)
		}
	}
}

// A log can answer with no entries below its tree size. That has to end the
// poll, otherwise it asks for the same page forever.
func TestFetchNewEntriesStopsOnEmptyPage(t *testing.T) {
	srv := newShortPageLog(t, generateCertDER(t, "example.com"), 1000, 0)
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "empty page"})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	svc := &CTLogsService{deduper: boom.NewInverseBloomFilter(100), ctx: ctx}
	source := &CTLogSource{Client: client, WindowSize: 256, LastSize: 500}

	if err := svc.fetchNewEntries(source); err != nil {
		t.Fatalf("the poll did not end by itself: %v", err)
	}
	if source.LastSize != 500 {
		t.Errorf("LastSize = %d after an empty page, want 500", source.LastSize)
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

// newFixedEntriesLog serves a fixed slice of raw CT entries and records the
// number of /ct/v1/get-entries requests received.
func newFixedEntriesLog(t *testing.T, rawEntries []map[string]string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var getEntriesCalls atomic.Int32
	treeSize := uint64(len(rawEntries))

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
		getEntriesCalls.Add(1)
		start, _ := strconv.ParseUint(r.URL.Query().Get("start"), 10, 64)
		end, _ := strconv.ParseUint(r.URL.Query().Get("end"), 10, 64)
		if start >= treeSize {
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": []map[string]string{}})
			return
		}
		if end >= treeSize {
			end = treeSize - 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": rawEntries[start : end+1]})
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &getEntriesCalls
}

func generateNonFatalCertDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key gen error: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{
				// AuthorityInfoAccess (1.3.6.1.5.5.7.1.1) with an empty ASN.1 SEQUENCE
				// triggers x509.NonFatalErrors in certificate-transparency-go/x509
				// while still parsing cleanly in Go's crypto/x509.
				Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1},
				Value: []byte{0x30, 0x00},
			},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert create: %v", err)
	}
	return der
}

func TestFetchNewEntriesSkipsUnparseableLeaf(t *testing.T) {
	badDER := []byte("not-a-valid-x509-certificate")
	goodDER := generateCertDER(t, "good.example.com")

	srv, calls := newFixedEntriesLog(t, []map[string]string{
		makeX509LeafEntry(badDER),
		makeX509LeafEntry(goodDER),
	})

	var retries atomic.Uint64
	var sleepCalls atomic.Int32
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "mixed log"},
		WithSleepFn(func(time.Duration) {
			sleepCalls.Add(1)
		}))
	if err != nil {
		t.Fatal(err)
	}
	client.retryCounter = &retries

	type delivered struct {
		index uint64
		cn    string
	}
	var got []delivered
	svc := &CTLogsService{
		deduper: boom.NewInverseBloomFilter(100),
		ctx:     context.Background(),
	}
	svc.options.Callback = func(meta EntryMeta, certData []byte, _ bool) {
		cert, parseErr := x509.ParseCertificate(certData)
		if parseErr != nil {
			t.Errorf("failed to parse callback cert: %v", parseErr)
			return
		}
		got = append(got, delivered{index: meta.Index, cn: cert.Subject.CommonName})
	}
	source := &CTLogSource{Client: client, WindowSize: 1000}

	if err := svc.fetchNewEntries(source); err != nil {
		t.Fatalf("fetchNewEntries returned error: %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("get-entries calls = %d, want 1", calls.Load())
	}
	if retries.Load() != 0 || sleepCalls.Load() != 0 {
		t.Errorf("retries = %d, sleepCalls = %d, want 0", retries.Load(), sleepCalls.Load())
	}
	if source.LastSize != 2 {
		t.Errorf("LastSize = %d, want 2", source.LastSize)
	}
	if len(got) != 1 {
		t.Fatalf("delivered %d certs, want 1 (%+v)", len(got), got)
	}
	if got[0].index != 1 || got[0].cn != "good.example.com" {
		t.Errorf("delivered = %+v, want {index:1 cn:good.example.com}", got[0])
	}
}

func TestGetEntriesPlaceholderIndexAlignment(t *testing.T) {
	badDER := []byte("corrupt-der")
	goodDER := generateCertDER(t, "aligned.example.com")

	// Place [badDER, goodDER] at indices 5 and 6 to verify non-zero start alignment.
	raw := make([]map[string]string, 7)
	for i := range raw[:5] {
		raw[i] = makeX509LeafEntry(badDER)
	}
	raw[5] = makeX509LeafEntry(badDER)
	raw[6] = makeX509LeafEntry(goodDER)

	srv, calls := newFixedEntriesLog(t, raw)
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "offset log"})
	if err != nil {
		t.Fatal(err)
	}

	entries, err := client.GetEntries(context.Background(), 5, 6)
	if err != nil {
		t.Fatalf("GetEntries returned error: %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("get-entries calls = %d, want 1", calls.Load())
	}
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}
	if entries[0].Index != 5 || entries[0].X509Cert != nil {
		t.Errorf("entries[0] = {Index:%d, X509Cert:%v}, want {Index:5, X509Cert:nil}", entries[0].Index, entries[0].X509Cert)
	}
	if entries[1].Index != 6 || entries[1].X509Cert == nil || entries[1].X509Cert.Subject.CommonName != "aligned.example.com" {
		t.Errorf("entries[1] unexpected: Index=%d X509Cert=%v", entries[1].Index, entries[1].X509Cert)
	}
}

func TestFetchNewEntriesAllUnparseableAdvancesLastSize(t *testing.T) {
	tests := []struct {
		name  string
		entry map[string]string
	}{
		{
			name:  "corrupt certificate DER",
			entry: makeX509LeafEntry([]byte("invalid-der")),
		},
		{
			name: "malformed leaf_input",
			entry: map[string]string{
				"leaf_input": base64.StdEncoding.EncodeToString([]byte{0xff, 0xff}),
				"extra_data": base64.StdEncoding.EncodeToString([]byte{0, 0, 0}),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, calls := newFixedEntriesLog(t, []map[string]string{tt.entry})
			var retries atomic.Uint64
			var sleepCalls atomic.Int32
			client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "bad batch log"},
				WithSleepFn(func(time.Duration) {
					sleepCalls.Add(1)
				}))
			if err != nil {
				t.Fatal(err)
			}
			client.retryCounter = &retries

			var delivered int
			svc := &CTLogsService{
				deduper: boom.NewInverseBloomFilter(100),
				ctx:     context.Background(),
			}
			svc.options.Callback = func(_ EntryMeta, _ []byte, _ bool) {
				delivered++
			}
			source := &CTLogSource{Client: client, WindowSize: 1000}

			if err := svc.fetchNewEntries(source); err != nil {
				t.Fatalf("fetchNewEntries returned error: %v", err)
			}
			if calls.Load() != 1 {
				t.Errorf("get-entries calls = %d, want 1", calls.Load())
			}
			if retries.Load() != 0 || sleepCalls.Load() != 0 {
				t.Errorf("retries = %d, sleepCalls = %d, want 0", retries.Load(), sleepCalls.Load())
			}
			if delivered != 0 {
				t.Errorf("delivered = %d, want 0", delivered)
			}
			if source.LastSize != 1 {
				t.Errorf("LastSize = %d, want 1", source.LastSize)
			}
		})
	}
}

func TestGetEntriesPreservesNonFatalX509Errors(t *testing.T) {
	nonFatalDER := generateNonFatalCertDER(t, "nonfatal.example.com")

	// Confirm the fixture genuinely produces a non-fatal ct/x509 parse error.
	entryMap := makeX509LeafEntry(nonFatalDER)
	leafBytes, err := base64.StdEncoding.DecodeString(entryMap["leaf_input"])
	if err != nil {
		t.Fatal(err)
	}
	extraBytes, err := base64.StdEncoding.DecodeString(entryMap["extra_data"])
	if err != nil {
		t.Fatal(err)
	}
	parsed, parseErr := ct.LogEntryFromLeaf(0, &ct.LeafEntry{LeafInput: leafBytes, ExtraData: extraBytes})
	if parseErr == nil || x509ct.IsFatal(parseErr) || parsed == nil || parsed.X509Cert == nil {
		t.Fatalf("fixture did not trigger x509.NonFatalErrors as expected: entry=%v err=%v", parsed, parseErr)
	}

	srv, calls := newFixedEntriesLog(t, []map[string]string{entryMap})
	var retries atomic.Uint64
	var sleepCalls atomic.Int32
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "nonfatal log"},
		WithSleepFn(func(time.Duration) {
			sleepCalls.Add(1)
		}))
	if err != nil {
		t.Fatal(err)
	}
	client.retryCounter = &retries

	var gotCN string
	svc := &CTLogsService{
		deduper: boom.NewInverseBloomFilter(100),
		ctx:     context.Background(),
	}
	svc.options.Callback = func(_ EntryMeta, certData []byte, _ bool) {
		cert, err := x509.ParseCertificate(certData)
		if err != nil {
			t.Errorf("failed to parse callback cert: %v", err)
			return
		}
		gotCN = cert.Subject.CommonName
	}
	source := &CTLogSource{Client: client, WindowSize: 1000}

	if err := svc.fetchNewEntries(source); err != nil {
		t.Fatalf("fetchNewEntries returned error: %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("get-entries calls = %d, want 1", calls.Load())
	}
	if retries.Load() != 0 || sleepCalls.Load() != 0 {
		t.Errorf("retries = %d, sleepCalls = %d, want 0", retries.Load(), sleepCalls.Load())
	}
	if source.LastSize != 1 {
		t.Errorf("LastSize = %d, want 1", source.LastSize)
	}
	if gotCN != "nonfatal.example.com" {
		t.Errorf("delivered CN = %q, want %q", gotCN, "nonfatal.example.com")
	}
}

func TestGetEntriesPermanent4xxDoesNotRetry(t *testing.T) {
	statuses := []int{
		http.StatusBadRequest,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusGone,
	}

	for _, status := range statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				http.Error(w, http.StatusText(status), status)
			}))
			t.Cleanup(srv.Close)

			var retries atomic.Uint64
			var sleepCalls atomic.Int32
			client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "4xx log"},
				WithSleepFn(func(time.Duration) {
					sleepCalls.Add(1)
				}))
			if err != nil {
				t.Fatal(err)
			}
			client.retryCounter = &retries

			_, err = client.GetEntries(context.Background(), 0, 1)
			if err == nil {
				t.Fatalf("expected error for HTTP %d, got nil", status)
			}
			var rspErr jsonclient.RspError
			if !errors.As(err, &rspErr) {
				t.Fatalf("expected jsonclient.RspError, got %T: %v", err, err)
			}
			if rspErr.StatusCode != status {
				t.Errorf("RspError.StatusCode = %d, want %d", rspErr.StatusCode, status)
			}
			if calls.Load() != 1 {
				t.Errorf("requests = %d, want 1", calls.Load())
			}
			if retries.Load() != 0 || sleepCalls.Load() != 0 {
				t.Errorf("retries = %d, sleepCalls = %d, want 0", retries.Load(), sleepCalls.Load())
			}
		})
	}
}

func TestGetEntriesTransientErrorsRetryAndRecover(t *testing.T) {
	statuses := []int{
		http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusServiceUnavailable,
	}
	goodEntry := makeX509LeafEntry(generateCertDER(t, "recovered.example.com"))

	for _, status := range statuses {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) <= 2 {
					http.Error(w, http.StatusText(status), status)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"entries": []map[string]string{goodEntry}})
			}))
			t.Cleanup(srv.Close)

			var retries atomic.Uint64
			client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "flaky log"},
				WithSleepFn(func(time.Duration) {}))
			if err != nil {
				t.Fatal(err)
			}
			client.retryCounter = &retries

			entries, err := client.GetEntries(context.Background(), 0, 0)
			if err != nil {
				t.Fatalf("expected recovery after HTTP %d, got error: %v", status, err)
			}
			if calls.Load() != 3 {
				t.Errorf("requests = %d, want 3", calls.Load())
			}
			if retries.Load() != 2 {
				t.Errorf("retries = %d, want 2", retries.Load())
			}
			if len(entries) != 1 || entries[0].X509Cert == nil || entries[0].X509Cert.Subject.CommonName != "recovered.example.com" {
				t.Fatalf("unexpected entries after recovery: %+v", entries)
			}
		})
	}
}

func TestGetEntriesInvalidRangeDoesNotRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	var retries atomic.Uint64
	var sleepCalls atomic.Int32
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "range log"},
		WithSleepFn(func(time.Duration) {
			sleepCalls.Add(1)
		}))
	if err != nil {
		t.Fatal(err)
	}
	client.retryCounter = &retries

	if _, err := client.GetEntries(context.Background(), 5, 3); err == nil {
		t.Error("expected error when start > end, got nil")
	}
	if _, err := client.GetEntries(context.Background(), 0, math.MaxUint64); err == nil {
		t.Error("expected error when end > math.MaxInt64, got nil")
	}
	if calls.Load() != 0 {
		t.Errorf("requests = %d, want 0", calls.Load())
	}
	if retries.Load() != 0 || sleepCalls.Load() != 0 {
		t.Errorf("retries = %d, sleepCalls = %d, want 0", retries.Load(), sleepCalls.Load())
	}
}

func TestGetEntriesBoundsExcessEntriesAtMaxInt64(t *testing.T) {
	goodEntry := makeX509LeafEntry(generateCertDER(t, "maxint.example.com"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"entries": []map[string]string{goodEntry, goodEntry, goodEntry},
		})
	}))
	t.Cleanup(srv.Close)

	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "excess log"})
	if err != nil {
		t.Fatal(err)
	}

	entries, err := client.GetEntries(context.Background(), math.MaxInt64, math.MaxInt64)
	if err != nil {
		t.Fatalf("GetEntries returned error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("len(entries) = %d, want 1", len(entries))
	}
	if entries[0].Index != math.MaxInt64 {
		t.Errorf("entries[0].Index = %d, want %d", entries[0].Index, int64(math.MaxInt64))
	}
	if entries[0].X509Cert == nil || entries[0].X509Cert.Subject.CommonName != "maxint.example.com" {
		t.Errorf("unexpected entry: %+v", entries[0])
	}
}

func TestGetEntriesEmptyLeafInputRetriesInsteadOfAdvancing(t *testing.T) {
	goodEntry := makeX509LeafEntry(generateCertDER(t, "after-schema-glitch.example.com"))
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"entries":[{}]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": []map[string]string{goodEntry}})
	}))
	t.Cleanup(srv.Close)

	var retries atomic.Uint64
	client, err := NewCTLogClient(CTLogInfo{URL: srv.URL, Description: "glitchy schema log"},
		WithSleepFn(func(time.Duration) {}))
	if err != nil {
		t.Fatal(err)
	}
	client.retryCounter = &retries

	entries, err := client.GetEntries(context.Background(), 0, 0)
	if err != nil {
		t.Fatalf("expected recovery after empty leaf_input, got error: %v", err)
	}
	if calls.Load() != 2 || retries.Load() != 1 {
		t.Errorf("calls = %d retries = %d, want 2 and 1", calls.Load(), retries.Load())
	}
	if len(entries) != 1 || entries[0].X509Cert == nil || entries[0].X509Cert.Subject.CommonName != "after-schema-glitch.example.com" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}

func TestGetEntriesCancelDoesNotLeakDefaultBackoffGoroutine(t *testing.T) {
	entered := make(chan struct{}, 20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	const workers = 10
	httpClient := srv.Client()
	if tr, ok := httpClient.Transport.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.DisableKeepAlives = true
		httpClient = &http.Client{Transport: cloned, Timeout: 5 * time.Second}
	}

	clients := make([]*CTLogClient, workers)
	for i := range clients {
		c, err := NewCTLogClient(
			CTLogInfo{URL: srv.URL, Description: "failing log"},
			WithHTTPClient(httpClient),
			WithMaxBackoff(5*time.Second),
		)
		if err != nil {
			t.Fatal(err)
		}
		clients[i] = c
	}

	// Settle any runtime goroutines before capturing the baseline.
	time.Sleep(20 * time.Millisecond)
	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(workers)
	for _, c := range clients {
		go func(c *CTLogClient) {
			defer wg.Done()
			_, _ = c.GetEntries(ctx, 0, 1)
		}(c)
	}

	for range workers {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("timed out waiting for CT log retries to enter backoff")
		}
	}
	time.Sleep(20 * time.Millisecond) // let each worker enter backoff sleep
	cancel()
	wg.Wait()

	// Wait briefly for scheduler teardown, still well before the 250ms minimum jittered backoff.
	time.Sleep(30 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > base+2 {
		t.Fatalf("goroutines leaked after cancel: baseline=%d after=%d", base, after)
	}
}
