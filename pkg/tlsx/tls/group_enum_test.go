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
		// tls12 makes the server negotiate TLS 1.2 with both a static RSA and
		// an ECDHE cipher suite, so a group it does not support can still
		// complete a handshake without being used
		tls12 bool
		want  []string
	}{
		{"classical only", []ctls.CurveID{ctls.X25519, ctls.CurveP256}, nil, false, []string{"X25519", "CurveP256"}},
		{"hybrid and classical", []ctls.CurveID{ctls.X25519MLKEM768, ctls.CurveP384}, nil, false, []string{"X25519MLKEM768", "CurveP384"}},
		{"ignores tls-groups", []ctls.CurveID{ctls.X25519, ctls.CurveP256}, []string{"X25519"}, false, []string{"X25519", "CurveP256"}},
		{"nist hybrid only", []ctls.CurveID{ctls.SecP256r1MLKEM768}, nil, false, []string{"SecP256r1MLKEM768"}},
		{"nist p384 hybrid only", []ctls.CurveID{ctls.SecP384r1MLKEM1024}, nil, false, []string{"SecP384r1MLKEM1024"}},
		{"pure mlkem only", []ctls.CurveID{ctls.MLKEM1024}, nil, false, []string{"MLKEM1024"}},
		{"tls 1.2 static rsa fallback", []ctls.CurveID{ctls.CurveP256}, nil, true, []string{"CurveP256"}},
	}
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			server.TLS = &ctls.Config{CurvePreferences: tc.server}
			connectOptions := clients.ConnectOptions{}
			if tc.tls12 {
				server.TLS.MaxVersion = ctls.VersionTLS12
				server.TLS.CipherSuites = []uint16{ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ctls.TLS_RSA_WITH_AES_128_GCM_SHA256}
				connectOptions.Ciphers = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256"}
			}
			server.StartTLS()
			defer server.Close()
			u, err := url.Parse(server.URL)
			require.NoError(t, err)

			client, err := tls.New(&clients.Options{Fastdialer: dialer, TLSGroups: tc.client, Timeout: 5})
			require.NoError(t, err)

			host := u.Hostname()
			got, err := client.EnumerateGroups(host, host, u.Port(), connectOptions)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
