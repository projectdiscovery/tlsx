package clients

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

// The revocation client keeps the settings of the retryable client the fetches
// used before it: the environment's proxy unless the scan sets both a proxy and
// a dialer, no connection reuse, a 4 KB bound on response headers and no
// verification of an https server.
func TestRevocationTransportKeepsRetryableSettings(t *testing.T) {
	client := revocationClientFor(nil)
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.Proxy, "HTTP_PROXY and HTTPS_PROXY apply to revocation fetches")
	require.True(t, transport.DisableKeepAlives, "connections are not reused")
	require.Equal(t, int64(4096), transport.MaxResponseHeaderBytes, "response headers are bounded")
	require.NotNil(t, transport.TLSClientConfig)
	require.True(t, transport.TLSClientConfig.InsecureSkipVerify, "an https server is not verified")
	require.Equal(t, uint16(tls.VersionTLS10), transport.TLSClientConfig.MinVersion)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	scanProxy := revocationClientFor(&Options{
		Proxy:      "socks5://127.0.0.1:1080",
		Fastdialer: dialer,
	})
	scanTransport, ok := scanProxy.Transport.(*http.Transport)
	require.True(t, ok)
	require.Nil(t, scanTransport.Proxy, "the scan's own proxy applies instead of the environment's")

	proxyWithoutDialer := revocationClientFor(&Options{Proxy: "socks5://127.0.0.1:1080"})
	proxyWithoutDialerTransport, ok := proxyWithoutDialer.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, proxyWithoutDialerTransport.Proxy, "the environment proxy applies when the scan has no dialer")

	t.Run("response headers are bounded", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Padding", strings.Repeat("a", 8<<10))
			_, _ = w.Write([]byte("crl"))
		}))
		defer server.Close()
		_, err := newRevocationCheck(nil, &x509.Certificate{}, time.Now()).get(server.URL)
		require.Error(t, err)
	})

	t.Run("https server is not verified", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("crl"))
		}))
		defer server.Close()
		body, err := newRevocationCheck(nil, &x509.Certificate{}, time.Now()).get(server.URL)
		require.NoError(t, err)
		require.Equal(t, "crl", string(body))
	})

	t.Run("connections are not reused", func(t *testing.T) {
		var conns atomic.Int32
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("crl"))
		}))
		server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				conns.Add(1)
			}
		}
		server.Start()
		defer server.Close()
		for i := 0; i < 2; i++ {
			response, err := client.Get(server.URL)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, response.Body)
			require.NoError(t, response.Body.Close())
		}
		require.Equal(t, int32(2), conns.Load())
	})
}
