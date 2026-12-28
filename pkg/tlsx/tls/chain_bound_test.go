package tls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
)

// TestTLSChainLengthIsBounded ensures a server cannot decide how many
// certificates tlsx converts and prints for one host. Every entry in the chain
// is converted and written to the output, so the number of certificates a
// server presents is the number of records the scan has to produce.
func TestTLSChainLengthIsBounded(t *testing.T) {
	log.SetOutput(io.Discard)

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

	client, err := tls.New(&clients.Options{Fastdialer: dialer, TLSChain: true, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	host := parsedURL.Hostname()
	response, err := client.ConnectWithOptions(host, host, parsedURL.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if len(response.Chain) > clients.MaxChainCertificates {
		t.Errorf("server sent %d chain certificates and %d were converted, want at most %d", presented-1, len(response.Chain), clients.MaxChainCertificates)
	}
	if got, want := len(response.Chain)+response.ChainTruncated, presented-1; got != want {
		t.Errorf("chain reports %d converted plus %d truncated, want %d presented", len(response.Chain), response.ChainTruncated, want)
	}
}
