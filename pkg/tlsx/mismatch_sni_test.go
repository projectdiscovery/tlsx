package tlsx_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/stretchr/testify/require"
)

// newNamedCertServer serves a certificate that names test.local and
// www.test.local only, with no IP address.
func newNamedCertServer(t *testing.T) *url.URL {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		DNSNames:     []string{"test.local", "www.test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &ctls.Config{Certificates: []ctls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	u, err := url.Parse(server.URL)
	require.NoError(t, err)
	return u
}

// TestMismatchedChecksRequestedSNI checks that a certificate is matched
// against the server name given with -sni, which is the name the server
// picked its certificate for, and against the target host only without one.
func TestMismatchedChecksRequestedSNI(t *testing.T) {
	u := newNamedCertServer(t)
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)

	cases := []struct {
		sni  string
		want bool
	}{
		{"", true}, // 127.0.0.1 is not named by the certificate
		{"test.local", false},
		{"www.test.local", false},
		{"other.example", true},
	}
	for _, mode := range []string{"ctls", "ztls", "openssl"} {
		t.Run(mode, func(t *testing.T) {
			service, err := tlsx.New(&clients.Options{ScanMode: mode, Fastdialer: dialer, Timeout: 5})
			if errors.Is(err, openssl.ErrNotAvailable) {
				t.Skip("openssl not available")
			}
			require.NoError(t, err)
			for _, tc := range cases {
				resp, err := service.ConnectWithOptions(u.Hostname(), u.Hostname(), u.Port(), clients.ConnectOptions{SNI: tc.sni})
				require.NoError(t, err, "sni %q", tc.sni)
				require.NotNil(t, resp.CertificateResponse, "sni %q", tc.sni)
				require.Equal(t, tc.want, resp.MisMatched, "sni %q", tc.sni)
			}
		})
	}
}
