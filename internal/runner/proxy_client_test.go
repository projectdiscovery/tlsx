package runner

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// closingTransport records that the client released its idle connections.
type closingTransport struct {
	closed bool
}

func (c *closingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not used in this test")
}

func (c *closingTransport) CloseIdleConnections() { c.closed = true }

// A proxied client keeps its idle connections, so it needs an idle timeout and
// it has to release them when the runner closes: the dialer's Close only clears
// its caches.
func TestRunnerReleasesProxiedConnectionsOnClose(t *testing.T) {
	runner, err := New(&clients.Options{Proxy: "socks5://127.0.0.1:1080", DisableUpdateCheck: true, Concurrency: 1, Retries: 1})
	require.NoError(t, err)

	transport, ok := runner.proxyClient.Transport.(*http.Transport)
	require.True(t, ok, "the proxied client uses an http transport")
	require.Equal(t, 90*time.Second, transport.IdleConnTimeout, "idle proxied connections are bounded")

	closer := &closingTransport{}
	runner.proxyClient = &http.Client{Transport: closer}
	require.NoError(t, runner.Close())
	require.True(t, closer.closed, "closing the runner releases the proxied client's idle connections")
}
