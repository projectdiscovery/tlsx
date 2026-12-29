package ctlogs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
)

func TestReproSerialFormat(t *testing.T) {
	serial := new(big.Int)
	serial.SetString("123456789012345678901234567890", 10)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "serial.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"serial.example"},
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	scan := clients.Convertx509toResponse(&clients.Options{}, "serial.example", cert, false)
	ct := ConvertCertificateToResponseWithMeta(cert, "test-log", false, &EntryMeta{})
	t.Logf("scan serial=%q", scan.Serial)
	t.Logf("ct   serial=%q", ct.CertificateResponse.Serial)
	if scan.Serial != ct.CertificateResponse.Serial {
		t.Logf("REPRODUCED: the two paths print different serials")
	}
}
