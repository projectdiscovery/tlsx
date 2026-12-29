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
	at     time.Time
}

func (c *closingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not used in this test")
}

func (c *closingTransport) CloseIdleConnections() { c.closed = true; c.at = time.Now() }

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

// The uploads a close flushes are the last work that can open a connection, so
// the idle connections are released after them, not before.
func TestRunnerReleasesProxiedConnectionsAfterTheUploads(t *testing.T) {
	runner, err := New(&clients.Options{Proxy: "socks5://127.0.0.1:1080", DisableUpdateCheck: true, Concurrency: 1, Retries: 1})
	require.NoError(t, err)

	uploads := &recordingUploader{}
	runner.pdcpWriter = uploads
	closer := &closingTransport{}
	runner.proxyClient = &http.Client{Transport: closer}

	require.NoError(t, runner.Close())

	require.True(t, uploads.closed, "the pending uploads are flushed")
	require.True(t, closer.closed, "the idle connections are released")
	require.False(t, closer.at.Before(uploads.at), "the transport is closed after the uploads finish")
}

// recordingUploader stands in for the PDCP upload writer and records when its
// final upload finishes.
type recordingUploader struct {
	closed bool
	at     time.Time
}

func (u *recordingUploader) Close() {
	u.closed = true
	u.at = time.Now()
}

func (u *recordingUploader) GetWriterCallback() func(*clients.Response) {
	return func(*clients.Response) {}
}
