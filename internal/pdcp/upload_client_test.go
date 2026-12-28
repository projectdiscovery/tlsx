package pdcp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// The upload leaves from the machine the scan runs on, so it has to use the
// client the scan built, which is the one that carries the proxy.
func TestUploadUsesTheClientItWasGiven(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"id":"assetid"}`))
	}))
	defer server.Close()

	var dialed atomic.Int32
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}}

	writer, err := NewUploadWriterCallback(context.Background(), &pdcpauth.PDCPCredentials{Server: server.URL, APIKey: "key"}, client)
	require.NoError(t, err)
	defer writer.Close()

	require.NoError(t, writer.upload([]byte(`[]`)))
	require.EqualValues(t, 1, dialed.Load(), "the upload did not use the client it was given")
	require.EqualValues(t, 1, hits.Load())
}
