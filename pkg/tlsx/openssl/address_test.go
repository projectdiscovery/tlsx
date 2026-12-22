package openssl

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func TestGetOpenSSLOptsAddress(t *testing.T) {
	tests := []struct {
		name        string
		hostname    string
		ip          string
		port        string
		clientOpts  *clients.Options
		connectOpts clients.ConnectOptions
		wantAddr    string
		wantErr     bool
	}{
		{
			name:       "empty ip with ScanAllIPs uses ipv4 hostname",
			hostname:   "192.0.2.1",
			ip:         "",
			port:       "443",
			clientOpts: &clients.Options{ScanAllIPs: true},
			wantAddr:   "192.0.2.1:443",
		},
		{
			name:       "empty ip with IPVersion 4 uses ipv4 hostname",
			hostname:   "192.0.2.1",
			ip:         "",
			port:       "443",
			clientOpts: &clients.Options{IPVersion: []string{"4"}},
			wantAddr:   "192.0.2.1:443",
		},
		{
			name:       "empty ip with ScanAllIPs uses ipv6 hostname",
			hostname:   "2001:db8::1",
			ip:         "",
			port:       "443",
			clientOpts: &clients.Options{ScanAllIPs: true},
			wantAddr:   "[2001:db8::1]:443",
		},
		{
			name:       "empty ip with IPVersion 6 uses ipv6 hostname",
			hostname:   "2001:db8::1",
			ip:         "",
			port:       "443",
			clientOpts: &clients.Options{IPVersion: []string{"6"}},
			wantAddr:   "[2001:db8::1]:443",
		},
		{
			name:       "empty ip with ScanAllIPs and IPVersion uses domain hostname",
			hostname:   "example.com",
			ip:         "",
			port:       "443",
			clientOpts: &clients.Options{ScanAllIPs: true, IPVersion: []string{"4", "6"}},
			wantAddr:   "example.com:443",
		},
		{
			name:        "empty ip in cipher enum mode with ScanAllIPs uses hostname",
			hostname:    "192.0.2.1",
			ip:          "",
			port:        "443",
			clientOpts:  &clients.Options{ScanAllIPs: true},
			connectOpts: clients.ConnectOptions{EnumMode: clients.Cipher, VersionTLS: "tls12"},
			wantAddr:    "192.0.2.1:443",
		},
		{
			name:       "valid ipv4 ip with ScanAllIPs dials ip",
			hostname:   "example.com",
			ip:         "192.0.2.10",
			port:       "443",
			clientOpts: &clients.Options{ScanAllIPs: true},
			wantAddr:   "192.0.2.10:443",
		},
		{
			name:       "valid ipv4 ip without ScanAllIPs dials ip",
			hostname:   "example.com",
			ip:         "192.0.2.10",
			port:       "443",
			clientOpts: &clients.Options{},
			wantAddr:   "192.0.2.10:443",
		},
		{
			name:       "valid ipv6 ip with IPVersion 6 dials ip",
			hostname:   "example.com",
			ip:         "2001:db8::10",
			port:       "443",
			clientOpts: &clients.Options{IPVersion: []string{"6"}},
			wantAddr:   "[2001:db8::10]:443",
		},
		{
			name:       "valid ip with empty hostname dials ip",
			hostname:   "",
			ip:         "192.0.2.10",
			port:       "443",
			clientOpts: &clients.Options{},
			wantAddr:   "192.0.2.10:443",
		},
		{
			name:       "empty ip without flags uses hostname",
			hostname:   "example.com",
			ip:         "",
			port:       "443",
			clientOpts: &clients.Options{},
			wantAddr:   "example.com:443",
		},
		{
			name:       "invalid ip with valid hostname falls back to hostname",
			hostname:   "example.com",
			ip:         "not-an-ip",
			port:       "443",
			clientOpts: &clients.Options{ScanAllIPs: true},
			wantAddr:   "example.com:443",
		},
		{
			name:       "invalid ip with empty hostname returns error",
			hostname:   "",
			ip:         "not-an-ip",
			port:       "443",
			clientOpts: &clients.Options{ScanAllIPs: true},
			wantErr:    true,
		},
		{
			name:       "empty hostname and empty ip returns error",
			hostname:   "",
			ip:         "",
			port:       "443",
			clientOpts: &clients.Options{},
			wantErr:    true,
		},
		{
			name:       "empty port returns error",
			hostname:   "example.com",
			ip:         "",
			port:       "",
			clientOpts: &clients.Options{},
			wantErr:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &Client{options: tc.clientOpts}
			opts, err := client.getOpenSSLopts(tc.hostname, tc.ip, tc.port, tc.connectOpts)
			if tc.wantErr {
				require.NotNil(t, err)
				return
			}
			require.Nil(t, err)
			require.Equal(t, tc.wantAddr, opts.Address)

			args, argsErr := opts.Args()
			require.NoError(t, argsErr)
			require.GreaterOrEqual(t, len(args), 3)
			require.Equal(t, "-connect", args[1])
			require.Equal(t, tc.wantAddr, args[2])
		})
	}
}

func TestConnectWithOptionsEmptyIPWithScanAllIPsAndIPVersion(t *testing.T) {
	if !IsAvailable() {
		t.Skip("openssl binary not available")
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()

	host, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	require.NoError(t, err)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	tests := []struct {
		name       string
		scanAllIPs bool
		ipVersion  []string
	}{
		{
			name:       "ScanAllIPs enabled",
			scanAllIPs: true,
		},
		{
			name:      "IPVersion 4 enabled",
			ipVersion: []string{"4"},
		},
		{
			name:       "ScanAllIPs and IPVersion 4 enabled",
			scanAllIPs: true,
			ipVersion:  []string{"4"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, err := New(&clients.Options{
				ScanAllIPs: tc.scanAllIPs,
				IPVersion:  tc.ipVersion,
				Fastdialer: dialer,
				Timeout:    5,
			})
			if errors.Is(err, ErrNotAvailable) {
				t.Skip("openssl binary not available")
			}
			require.NoError(t, err)

			resp, err := client.ConnectWithOptions(host, "", port, clients.ConnectOptions{SNI: "example.com"})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.True(t, resp.ProbeStatus)
			require.Equal(t, host, resp.Host)
			require.Equal(t, host, resp.IP)
			require.Equal(t, port, resp.Port)
			require.Equal(t, "openssl", resp.TLSConnection)
		})
	}
}
