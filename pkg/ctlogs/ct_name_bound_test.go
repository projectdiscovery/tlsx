package ctlogs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// A certificate in a CT log can carry a subject of any length and as many
// organizations and email addresses as it likes, and every one is recorded and
// printed, so the CT converter applies the same name bounds as the scan one.
func TestConvertCertificateToResponseBoundsNames(t *testing.T) {
	orgs := make([]string, 0, 20)
	emails := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		orgs = append(orgs, "Organisation")
		emails = append(emails, "person@example.com")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: strings.Repeat("s", 4000), Organization: orgs},
		Issuer:         pkix.Name{CommonName: strings.Repeat("i", 4000), Organization: orgs},
		EmailAddresses: emails,
		DNSNames:       []string{"host.example.com"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	response := ConvertCertificateToResponse(cert, "ct-source", false)
	require.NotNil(t, response)
	require.LessOrEqual(t, utf8.RuneCountInString(response.SubjectCN), clients.MaxNameLength)
	require.LessOrEqual(t, utf8.RuneCountInString(response.IssuerCN), clients.MaxNameLength)
	require.LessOrEqual(t, utf8.RuneCountInString(response.SubjectDN), clients.MaxNameLength)
	require.LessOrEqual(t, utf8.RuneCountInString(response.IssuerDN), clients.MaxNameLength)
	require.Len(t, response.SubjectOrg, clients.MaxNameListLength)
	require.Len(t, response.IssuerOrg, clients.MaxNameListLength)
	require.Len(t, response.Emails, clients.MaxNameListLength)
}
