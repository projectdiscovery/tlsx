package ztls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	zx509 "github.com/zmap/zcrypto/x509"
)

// TestConvertCertificateToResponseBoundsSubjectAN covers the ztls converter:
// the certificate a host presents decides how many names it lists, and every
// name is kept and printed, so the list needs the same bound the other two
// converters apply.
func TestConvertCertificateToResponseBoundsSubjectAN(t *testing.T) {
	const names = clients.MaxSubjectAN + 25
	dnsNames := make([]string, 0, names)
	for i := 0; i < names; i++ {
		dnsNames = append(dnsNames, fmt.Sprintf("host-%d.example", i))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "big.example"},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := zx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	response := ConvertCertificateToResponse(&clients.Options{}, "big.example", cert)
	if response == nil {
		t.Fatal("no response for the certificate")
	}
	if got, want := len(response.SubjectAN), clients.MaxSubjectAN; got != want {
		t.Errorf("kept %d subject alternative names, want %d", got, want)
	}
	if got, want := response.SubjectANTruncated, names-clients.MaxSubjectAN; got != want {
		t.Errorf("reports %d names left out, want %d", got, want)
	}
}
