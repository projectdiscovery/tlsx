package runner

import (
	"net/http"
	"testing"

	updateutils "github.com/projectdiscovery/utils/update"

	"github.com/stretchr/testify/require"
)

// The update client is package-wide, so the proxy client must be in place only
// for the check that needs it: once the check returns, the previous client is
// back, before the caller carries on.
func TestWithUpdateClientRestoresTheClientItReplaced(t *testing.T) {
	previous := updateutils.DefaultHttpClient
	t.Cleanup(func() { updateutils.DefaultHttpClient = previous })

	sentinel := &http.Client{}
	updateutils.DefaultHttpClient = sentinel
	proxyClient := &http.Client{Transport: &http.Transport{}}

	var swappedDuringCheck bool
	withUpdateClient(proxyClient, func() {
		swappedDuringCheck = updateutils.DefaultHttpClient != sentinel
		require.Same(t, proxyClient.Transport, updateutils.DefaultHttpClient.Transport)
	})

	require.True(t, swappedDuringCheck, "the check should run on the proxy client")
	require.Same(t, sentinel, updateutils.DefaultHttpClient, "the previous client should be back once the check returns")
}

// Without a proxy there is nothing to route, so the client is left alone.
func TestWithUpdateClientWithoutProxyLeavesTheClientAlone(t *testing.T) {
	previous := updateutils.DefaultHttpClient
	t.Cleanup(func() { updateutils.DefaultHttpClient = previous })

	sentinel := &http.Client{}
	updateutils.DefaultHttpClient = sentinel

	called := false
	withUpdateClient(nil, func() {
		called = true
		require.Same(t, sentinel, updateutils.DefaultHttpClient)
	})

	require.True(t, called)
	require.Same(t, sentinel, updateutils.DefaultHttpClient)
}
