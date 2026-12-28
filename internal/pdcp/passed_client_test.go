package pdcp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// A client given by the runner meets a redirect to another host: the key and
// team id must not arrive there, and the shared client keeps its own policy.
func TestPassedClientKeepsKeyOnTheUploadHost(t *testing.T) {
	var mu sync.Mutex
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		leaked = r.Header.Get(pdcpauth.ApiKeyHeaderName) + "|" + r.Header.Get(teamIDHeader)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		port := other.Listener.Addr().(*net.TCPAddr).Port
		http.Redirect(w, r, fmt.Sprintf("http://other.test:%d/stolen", port), http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	shared := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(addr); err == nil && host == "other.test" {
			addr = other.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}}
	client := newUploadClient(shared)
	require.Nil(t, shared.CheckRedirect, "the shared client must not be changed")

	for name, c := range map[string]*http.Client{"HTTPClient": client.HTTPClient, "HTTPClient2": client.HTTPClient2} {
		if c == nil {
			continue
		}
		require.NotNil(t, c.CheckRedirect, name)
		mu.Lock()
		leaked = ""
		mu.Unlock()
		req, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("{}"))
		require.NoError(t, err)
		req.Header.Set(pdcpauth.ApiKeyHeaderName, "secret")
		req.Header.Set(teamIDHeader, "team")
		resp, err := c.Do(req)
		require.NoError(t, err, name)
		_ = resp.Body.Close()
		mu.Lock()
		require.Equal(t, "|", leaked, name)
		mu.Unlock()
	}
}
