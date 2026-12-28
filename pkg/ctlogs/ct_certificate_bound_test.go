package ctlogs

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
	"github.com/stretchr/testify/require"
)

// A CT log entry carries a certificate the log chose, so the conversion has to
// keep the same bounds a scanned certificate gets.
func TestConvertCertificateToResponseBoundsCertificateFields(t *testing.T) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "ctbound.example",
			Organization: []string{"Example Org"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	for i := 0; i < 1200; i++ {
		template.Subject.OrganizationalUnit = append(template.Subject.OrganizationalUnit, fmt.Sprintf("unit-%04d", i))
		template.DNSNames = append(template.DNSNames, fmt.Sprintf("host-%04d.example.com", i))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Greater(t, len(cert.Subject.String()), 512, "the certificate carries more than the bound")

	response := ConvertCertificateToResponseWithMeta(cert, "test-log", false, &EntryMeta{})
	require.NotNil(t, response)
	require.LessOrEqual(t, len(response.CertificateResponse.SubjectDN), 512)
	require.LessOrEqual(t, len(response.CertificateResponse.IssuerDN), 512)
	kept, _ := clients.BoundSubjectAN(cert.DNSNames)
	require.Len(t, response.CertificateResponse.SubjectAN, len(kept), "the names kept are the bound's worth")
	require.Less(t, len(response.CertificateResponse.SubjectAN), len(cert.DNSNames), "the list was cut")
}
