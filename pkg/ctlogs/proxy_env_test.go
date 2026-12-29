package ctlogs

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// Without a scan dialer the service has to take the proxy from the environment,
// which is what a run with HTTP_PROXY and no -proxy relies on; with one, the
// connections go through the scan's own route and the environment is not used.
func TestServiceHTTPClientFollowsTheConfiguredDialer(t *testing.T) {
	withoutDialer := newServiceHTTPClient(ServiceOptions{})
	plain, ok := withoutDialer.Transport.(*boundedTransport).base.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, plain.Proxy, "without a dialer the environment proxy applies")

	withDialer := newServiceHTTPClient(ServiceOptions{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, nil
	}})
	proxied, ok := withDialer.Transport.(*boundedTransport).base.(*http.Transport)
	require.True(t, ok)
	require.Nil(t, proxied.Proxy, "the scan's dialer is the route, so the environment proxy is not used")
}
