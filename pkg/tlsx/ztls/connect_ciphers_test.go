package ztls_test

import (
	ctls "crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
)

// ConnectOptions.Ciphers must shape the connection it is passed with, and only
// that one. It used to be written to the client's shared config after the
// per-call copy was taken, so the first call ignored it and every later call,
// from any goroutine, inherited it.
func TestConnectOptionsCiphersApplyToThatConnectionOnly(t *testing.T) {
	log.SetOutput(io.Discard)

	var mu sync.Mutex
	var offered [][]uint16
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = &ctls.Config{
		MinVersion: ctls.VersionTLS12,
		MaxVersion: ctls.VersionTLS12,
		GetConfigForClient: func(hello *ctls.ClientHelloInfo) (*ctls.Config, error) {
			mu.Lock()
			offered = append(offered, append([]uint16(nil), hello.CipherSuites...))
			mu.Unlock()
			return nil, nil
		},
	}
	server.StartTLS()
	defer server.Close()

	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	client, err := ztls.New(&clients.Options{Fastdialer: dialer, Timeout: 5})
	require.NoError(t, err)

	only := "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	_, err = client.ConnectWithOptions(u.Hostname(), u.Hostname(), u.Port(), clients.ConnectOptions{Ciphers: []string{only}, VersionTLS: "tls12"})
	require.NoError(t, err)
	_, err = client.ConnectWithOptions(u.Hostname(), u.Hostname(), u.Port(), clients.ConnectOptions{VersionTLS: "tls12"})
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, offered, 2)
	require.Equal(t, []uint16{ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, offered[0], "the call that passed Ciphers must offer only those")
	require.Greater(t, len(offered[1]), 1, "a later call without Ciphers must not inherit them")
}
