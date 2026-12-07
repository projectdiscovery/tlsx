package tls_test

import (
	ctls "crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/stretchr/testify/require"
)

func TestEnumerateGroups(t *testing.T) {
	cases := []struct {
		name   string
		server []ctls.CurveID
		// client restricts the main handshake and must not narrow the enumeration
		client []string
		want   []string
	}{
		{"classical only", []ctls.CurveID{ctls.X25519, ctls.CurveP256}, nil, []string{"X25519", "CurveP256"}},
		{"hybrid and classical", []ctls.CurveID{ctls.X25519MLKEM768, ctls.CurveP384}, nil, []string{"X25519MLKEM768", "CurveP384"}},
		{"ignores tls-groups", []ctls.CurveID{ctls.X25519, ctls.CurveP256}, []string{"X25519"}, []string{"X25519", "CurveP256"}},
	}
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			server.TLS = &ctls.Config{CurvePreferences: tc.server}
			server.StartTLS()
			defer server.Close()
			u, err := url.Parse(server.URL)
			require.NoError(t, err)

			client, err := tls.New(&clients.Options{Fastdialer: dialer, TLSGroups: tc.client, Timeout: 5})
			require.NoError(t, err)

			host := u.Hostname()
			got, err := client.EnumerateGroups(host, host, u.Port(), clients.ConnectOptions{})
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
