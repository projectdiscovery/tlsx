package ztls_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"crypto/mldsa"
	ctls "crypto/tls"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
)

func TestZTLSSignatureAlgorithms(t *testing.T) {
	for _, test := range []struct {
		name   string
		alg    x509.SignatureAlgorithm
		keyGen func() (crypto.Signer, error)
		want   string
	}{
		{name: "ML-DSA-44", alg: x509.MLDSA44, keyGen: func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA44()) }, want: "ML-DSA-44"},
		{name: "ML-DSA-65", alg: x509.MLDSA65, keyGen: func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) }, want: "ML-DSA-65"},
		{name: "ML-DSA-87", alg: x509.MLDSA87, keyGen: func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) }, want: "ML-DSA-87"},
	} {
		t.Run(test.name, func(t *testing.T) {
			issuerKey, err := test.keyGen()
			if err != nil {
				t.Skipf("ML-DSA key generation unavailable: %s", err)
			}
			leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			runZTLSSignatureAlgorithmCase(t, issuerKey, leafKey, test.alg, test.want)
		})
	}
}

func TestZTLSFieldUsesCertificateSignatureNotTLSCertificateVerify(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Skipf("ML-DSA key generation unavailable: %s", err)
	}

	// TLS CertificateVerify uses the ML-DSA leaf key, while the X.509
	// certificate itself is signed by the ECDSA issuer.
	runZTLSSignatureAlgorithmCase(t, issuerKey, leafKey, x509.ECDSAWithSHA256, "ECDSA-SHA256")
}

func runZTLSSignatureAlgorithmCase(t *testing.T, issuerKey, leafKey crypto.Signer, signatureAlgorithm x509.SignatureAlgorithm, want string) {
	t.Helper()
	now := time.Now()
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tlsx test issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    signatureAlgorithm,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerCert, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: signatureAlgorithm,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuerCert, leafKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &ctls.Config{
		MinVersion: ctls.VersionTLS13,
		MaxVersion: ctls.VersionTLS13,
		Certificates: []ctls.Certificate{{
			Certificate: [][]byte{leafDER, issuerDER},
			PrivateKey:  leafKey,
		}},
	}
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
	response, err := client.ConnectWithOptions("127.0.0.1", "127.0.0.1", parsedURL.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatalf("ztls handshake failed: %s", err)
	}
	if got := response.SignatureAlgorithm; got != want {
		t.Fatalf("expected leaf signature %q, got %q", want, got)
	}
	if len(response.Chain) != 1 {
		t.Fatalf("expected one issuer in chain, got %d", len(response.Chain))
	}
	if got := response.Chain[0].SignatureAlgorithm; got != want {
		t.Fatalf("expected issuer signature %q, got %q", want, got)
	}
}
