package auto

import (
	ctls "crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/stretchr/testify/require"
)

func TestNewWithProxy(t *testing.T) {
	client, err := New(&clients.Options{Proxy: "socks5://127.0.0.1:1080"})
	require.NoError(t, err)
	require.NotNil(t, client)
	require.Nil(t, client.opensslClient)
}

func TestNewWithProxyAndOpenSSLOnlyCipher(t *testing.T) {
	if !openssl.IsAvailable() {
		t.Skip("openssl binary not available")
	}
	client, err := New(&clients.Options{
		Proxy:   "socks5://127.0.0.1:1080",
		Ciphers: []string{"ECDHE-RSA-AES128-GCM-SHA256"},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, openssl.ErrProxyNotSupported)
	require.Nil(t, client)
}

func TestNewWithALPN(t *testing.T) {
	client, err := New(&clients.Options{ALPN: []string{"h2"}})
	require.NoError(t, err)
	require.NotNil(t, client)
	require.NotNil(t, client.tlsClient)
	require.NotNil(t, client.ztlsClient)
	require.Nil(t, client.opensslClient)
}

func TestNewWithALPNAndOpenSSLOnlyCipher(t *testing.T) {
	if !openssl.IsAvailable() {
		t.Skip("openssl binary not available")
	}
	client, err := New(&clients.Options{
		ALPN:    []string{"h2"},
		Ciphers: []string{"ECDHE-RSA-AES128-GCM-SHA256"},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, openssl.ErrALPNNotSupported)
	require.Nil(t, client)
}

func TestConnectWithALPNNoOpenSSLFallback(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = &ctls.Config{NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	defer server.Close()

	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	client, err := New(&clients.Options{
		Fastdialer: dialer,
		ALPN:       []string{"h2"},
		Retries:    1,
		Timeout:    5,
	})
	require.NoError(t, err)

	resp, err := client.ConnectWithOptions(u.Hostname(), u.Hostname(), u.Port(), clients.ConnectOptions{})
	require.Error(t, err)
	require.Nil(t, resp)
}
