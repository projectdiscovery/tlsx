package ctlogs

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The CT log mode fetches the log list and every log's entries itself. Those
// fetches have to leave through the dialer the scan was configured with,
// otherwise a scan run behind -proxy still connects to Google and to every
// log operator from the address of the machine running it.
func TestServiceHTTPClientDialsThroughTheConfiguredDialer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "{}")
	}))
	defer server.Close()

	var dialed atomic.Int32
	options := defaultServiceOptions()
	WithDialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})(&options)

	client := newServiceHTTPClient(options)
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("fetch through the configured dialer: %v", err)
	}
	_ = response.Body.Close()

	if dialed.Load() == 0 {
		t.Fatal("the CT log client did not dial through the configured dialer")
	}
}

// A log decides how much it sends. Without a bound a single log can stream
// until the process runs out of memory, so the client has to stop reading.
func TestServiceHTTPClientStopsReadingAnOversizedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.CopyN(w, strings.NewReader(strings.Repeat("a", 1<<20)), 1<<20)
	}))
	defer server.Close()

	options := defaultServiceOptions()
	WithMaxResponseBytes(4096)(&options)

	client := newServiceHTTPClient(options)
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(response.Body)
	if err == nil {
		t.Fatalf("read %d bytes from a body past the bound without an error", len(body))
	}
	if len(body) > 4096 {
		t.Fatalf("read %d bytes past a 4096 byte bound", len(body))
	}
}

// Without a scan dialer the standard transport was in use, and it takes the
// proxy from the environment. The CT fetches have to keep doing that.
func TestServiceHTTPClientKeepsEnvironmentProxies(t *testing.T) {
	options := defaultServiceOptions()
	transport := newServiceHTTPClient(options).Transport.(*boundedTransport).base.(*http.Transport)
	if transport.Proxy == nil {
		t.Fatal("the client without a scan dialer ignores the environment proxy")
	}

	WithDialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})(&options)
	transport = newServiceHTTPClient(options).Transport.(*boundedTransport).base.(*http.Transport)
	if transport.Proxy != nil {
		t.Fatal("the client with a scan dialer would chain the environment proxy after it")
	}
}
