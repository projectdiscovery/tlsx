package openssl

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// Scan workers share one *clients.Options, so the openssl client must floor the
// timeout on a local value and never write it back (run with -race).
func TestSharedOptionsAreNotMutated(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	require.NoError(t, err)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	opts := &clients.Options{Fastdialer: dialer}
	client, err := New(opts)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = client.ConnectWithOptions(parsed.Hostname(), parsed.Hostname(), parsed.Port(), clients.ConnectOptions{})
		}()
	}
	wg.Wait()
	require.Zero(t, opts.Timeout, "shared options were modified")
}

func TestScanTimeoutFloor(t *testing.T) {
	for _, tc := range []struct {
		in   int
		want time.Duration
	}{{0, 3 * time.Second}, {2, 3 * time.Second}, {3, 3 * time.Second}, {10, 10 * time.Second}} {
		client := &Client{options: &clients.Options{Timeout: tc.in}}
		require.Equal(t, tc.want, client.scanTimeout())
		require.Equal(t, tc.in, client.options.Timeout)
	}
}
