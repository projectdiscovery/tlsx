package clients

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestBoundSubjectDN(t *testing.T) {
	short := "CN=example.com,O=Example"
	kept, total := BoundSubjectDN(short)
	require.Equal(t, short, kept)
	require.Equal(t, len(short), total)

	var builder strings.Builder
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&builder, "OU=unit-%04d,", i)
	}
	long := builder.String()

	kept, total = BoundSubjectDN(long)
	require.Equal(t, utf8.RuneCountInString(long), total, "the caller learns how long the name was")
	require.LessOrEqual(t, utf8.RuneCountInString(kept), maxSubjectDN, "the name stops at the bound")
	require.True(t, strings.HasPrefix(long, kept), "the part kept is the start of the name")
	require.True(t, strings.HasSuffix(kept, ","), "the cut falls on a component boundary")

	// the bound counts characters, not bytes
	wide := "O=" + strings.Repeat("界", 400)
	kept, total = BoundSubjectDN(wide)
	require.Equal(t, 402, total, "a wide rune counts once")
	require.Equal(t, wide, kept, "a name inside the bound is kept whole")
	require.Greater(t, len(wide), maxSubjectDN, "the same name is over the bound in bytes")

	// an escaped comma is part of a value, not a boundary
	escaped := "CN=example.com,O=" + strings.Repeat("x", 100) + `\,` + strings.Repeat("y", 600)
	kept, _ = BoundSubjectDN(escaped)
	require.Equal(t, "CN=example.com,", kept, "the cut falls on the only real boundary")
}

func TestConvertx509toResponseBoundsCertificateFields(t *testing.T) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "bigdn.example",
			Organization: []string{"Example Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"bigdn.example"},
		BasicConstraintsValid: true,
	}
	for i := 0; i < 200; i++ {
		template.Subject.OrganizationalUnit = append(template.Subject.OrganizationalUnit, fmt.Sprintf("unit-%04d", i))
		template.Subject.Organization = append(template.Subject.Organization, fmt.Sprintf("org-%04d", i))
		template.EmailAddresses = append(template.EmailAddresses, fmt.Sprintf("mail-%04d@example.com", i))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Greater(t, len(cert.Subject.String()), maxSubjectDN, "the certificate carries more than the bound")

	response := Convertx509toResponse(&Options{}, "bigdn.example", cert, false)

	require.LessOrEqual(t, len(response.SubjectDN), maxSubjectDN, "the subject name is bounded")
	require.LessOrEqual(t, len(response.IssuerDN), maxSubjectDN, "the issuer name is bounded")
	require.Len(t, response.SubjectOrg, maxCertificateList, "the subject organizations are bounded")
	require.Len(t, response.IssuerOrg, maxCertificateList, "the issuer organizations are bounded")
	require.Len(t, response.Emails, maxCertificateList, "the email addresses are bounded")
	require.Equal(t, cert.Subject.Organization[:maxCertificateList], response.SubjectOrg, "the values kept are the ones the certificate lists first")
}
