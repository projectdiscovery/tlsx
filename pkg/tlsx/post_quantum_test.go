package tlsx_test

import (
	ctls "crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// TestConnectPostQuantum ensures the service classifies every connection, so
// the post-quantum readiness reaches the output of each scan mode.
func TestConnectPostQuantum(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	tests := []struct {
		name  string
		group ctls.CurveID
		want  *clients.PostQuantum
	}{
		{"hybrid", ctls.X25519MLKEM768, &clients.PostQuantum{KeyExchange: clients.PostQuantumHybrid, Certificate: clients.PostQuantumClassical}},
		{"classical", ctls.X25519, &clients.PostQuantum{KeyExchange: clients.PostQuantumClassical, Certificate: clients.PostQuantumClassical}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			server.TLS = &ctls.Config{CurvePreferences: []ctls.CurveID{tt.group}}
			server.StartTLS()
			defer server.Close()
			u, err := url.Parse(server.URL)
			require.NoError(t, err)
			host := u.Hostname()

			client, err := tlsx.New(&clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 5, Fastdialer: dialer})
			require.NoError(t, err)
			resp, err := client.ConnectWithOptions(host, host, u.Port(), clients.ConnectOptions{})
			require.NoError(t, err)
			require.Equal(t, tt.want, resp.PostQuantum)
		})
	}
}
