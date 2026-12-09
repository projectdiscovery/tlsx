package auto

import (
	"testing"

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
