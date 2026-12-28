package openssl_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	ctls "crypto/tls"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
)

// TestOpenSSLChainLengthIsBounded is the openssl backend half of the cap: the
// chain it reports has to stop at the same number of certificates as the ctls
// client, whatever the server presents.
func TestOpenSSLChainLengthIsBounded(t *testing.T) {
	const presented = 40
	chain := make([][]byte, 0, presented)
	var leafKey *ecdsa.PrivateKey
	for i := 0; i < presented; i++ {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: "localhost"},
			DNSNames:     []string{"localhost"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, der)
		if i == 0 {
			leafKey = key
		}
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = &ctls.Config{Certificates: []ctls.Certificate{{Certificate: chain, PrivateKey: leafKey}}}
	server.StartTLS()
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	client, err := openssl.New(&clients.Options{Fastdialer: dialer, TLSChain: true, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	host := parsedURL.Hostname()
	response, err := client.ConnectWithOptions(host, host, parsedURL.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Chain) > clients.MaxChainCertificates {
		t.Errorf("openssl backend converted %d chain certificates, want at most %d", len(response.Chain), clients.MaxChainCertificates)
	}
	if got, want := len(response.Chain)+response.ChainTruncated, presented-1; got != want {
		t.Errorf("chain reports %d converted plus %d truncated, want %d presented", len(response.Chain), response.ChainTruncated, want)
	}
}
