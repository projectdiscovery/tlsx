package clients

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

	"github.com/stretchr/testify/require"
)

// A certificate can carry about eleven thousand names inside the 256 KiB a TLS
// handshake allows, and one output line is printed for each. The list that is
// kept and printed stops at the bound, and says how many the certificate has.
func TestBoundSubjectAN(t *testing.T) {
	names := make([]string, 0, 5000)
	for i := 0; i < 5000; i++ {
		names = append(names, fmt.Sprintf("host%05d.example.com", i))
	}

	kept, total := BoundSubjectAN(names)
	require.Len(t, kept, maxSubjectAN, "the list stops at the bound")
	require.Equal(t, 5000, total, "the count is what the certificate carries, not what was kept")
	require.Equal(t, names[:maxSubjectAN], kept, "the names kept are the ones the certificate lists first")
	require.Equal(t, maxSubjectAN, cap(kept), "the kept list does not hold on to the names it left out")

	// capacity alone would also pass for a three-index slice of the original
	// array, so the kept list is shown to be its own: writing to the input does
	// not reach it
	first := kept[0]
	names[0] = "changed.example.com"
	require.Equal(t, first, kept[0], "the kept list does not share storage with the names it was given")
	names[0] = first

	short := names[:10]
	kept, total = BoundSubjectAN(short)
	require.Equal(t, short, kept, "a certificate under the bound is untouched")
	require.Equal(t, 10, total)
}

// The response a certificate turns into carries the bounded list, while the
// checks that read the certificate keep seeing every name.
func TestConvertx509toResponseBoundsSubjectAN(t *testing.T) {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	var names []string
	for i := 0; i < 5000; i++ {
		names = append(names, fmt.Sprintf("host%05d.example.com", i))
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bounded.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	response := Convertx509toResponse(&Options{}, "bounded.test", cert, false)
	require.Len(t, response.SubjectAN, maxSubjectAN, "the response keeps a bounded list")

	// the last name is past the bound, and a host that only that name matches is
	// still recognised as the certificate's, because the check reads the parsed
	// certificate rather than the kept list
	require.NotContains(t, response.SubjectAN, names[len(names)-1])
	require.False(t, IsMisMatchedCert(names[len(names)-1], append(IPAddressesToStrings(cert.IPAddresses), append(cert.DNSNames, cert.Subject.CommonName)...)))

	// the response the scan builds says the same for that host, so the check is
	// reading the certificate and not the kept list
	beyond := Convertx509toResponse(&Options{}, names[len(names)-1], cert, false)
	require.False(t, beyond.MisMatched, "a name past the kept list still belongs to the certificate")
}
