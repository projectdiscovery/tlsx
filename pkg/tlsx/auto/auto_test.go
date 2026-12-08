package auto

import (
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func TestNewWithProxy(t *testing.T) {
	client, err := New(&clients.Options{Proxy: "socks5://127.0.0.1:1080"})
	require.NoError(t, err)
	require.NotNil(t, client)
	require.Nil(t, client.opensslClient)
}
