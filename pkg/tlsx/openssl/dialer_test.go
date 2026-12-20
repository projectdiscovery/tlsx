package openssl

import (
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func TestNewCreatesDialer(t *testing.T) {
	c, err := New(&clients.Options{})
	require.NoError(t, err)
	require.NotNil(t, c.dialer)
}

func TestNewKeepsProvidedDialer(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	c, err := New(&clients.Options{Fastdialer: dialer})
	require.NoError(t, err)
	require.Same(t, dialer, c.dialer)
}
