package ztls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
)

// TestZTLSChainLengthIsBounded covers the ztls backend, which a scan reaches
// with -scan-mode ztls, with -certs-only, and through the auto fallback after a
// ctls failure. Its chain is a different type, so the cap has to be applied
// there too or a host can still make the scan convert and print a whole chain.
func TestZTLSChainLengthIsBounded(t *testing.T) {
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
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: leafKey}}}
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

	client, err := ztls.New(&clients.Options{Fastdialer: dialer, TLSChain: true, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	host := parsedURL.Hostname()
	response, err := client.ConnectWithOptions(host, host, parsedURL.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(response.Chain), clients.MaxChainCertificates; got != want {
		t.Errorf("ztls backend kept %d chain certificates, want exactly %d", got, want)
	}
	if got, want := response.ChainTruncated, presented-1-clients.MaxChainCertificates; got != want {
		t.Errorf("ztls backend reports %d truncated, want %d", got, want)
	}
}
