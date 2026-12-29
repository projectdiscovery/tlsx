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

	ct "github.com/google/certificate-transparency-go"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	boom "github.com/tylertreat/BoomFilters"
)

func certWith(t *testing.T, cn string, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestDistinctCertificatesAreNotDedupedAsOne checks the uniqueness key the CT
// streaming mode builds from the issuer name and the serial number. Two
// different certificates whose issuer and serial concatenate to the same
// string are counted as one certificate and the second is dropped.
func TestDistinctCertificatesAreNotDedupedAsOne(t *testing.T) {
	// issuer "CN=Ex1" with serial 23 and issuer "CN=Ex12" with serial 3 both
	// give "CN=Ex123"
	first := certWith(t, "Ex1", 23)
	second := certWith(t, "Ex12", 3)

	service := &CTLogsService{deduper: boom.NewInverseBloomFilter(1000)}
	source := &CTLogSource{}
	for i, der := range [][]byte{first, second} {
		parsed, err := ctx509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("entry %d parse: %s", i, err)
		}
		entry := &ct.LogEntry{X509Cert: parsed}
		if err := service.processEntry(source, entry, uint64(i)); err != nil {
			t.Fatalf("entry %d: %s", i, err)
		}
	}

	if got := service.uniqueCert.Load(); got != 2 {
		t.Errorf("two different certificates gave %d unique, want 2 (duplicates counted: %d)", got, service.duplicates.Load())
	}
}
