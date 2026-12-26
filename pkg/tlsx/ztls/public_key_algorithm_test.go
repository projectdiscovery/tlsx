package ztls_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
	zx509 "github.com/zmap/zcrypto/x509"
)

// The same certificate must be reported with the same public key algorithm
// whichever engine scanned it: auto mode can pick either one.
func TestZTLSPublicKeyAlgorithmMatchesCTLS(t *testing.T) {
	for name, parameters := range map[string]mldsa.Parameters{
		"ML-DSA-44": mldsa.MLDSA44(),
		"ML-DSA-65": mldsa.MLDSA65(),
		"ML-DSA-87": mldsa.MLDSA87(),
	} {
		t.Run(name, func(t *testing.T) {
			key, err := mldsa.GenerateKey(parameters)
			require.NoError(t, err)
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "algorithms.test"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			zcert, err := zx509.ParseCertificate(der)
			require.NoError(t, err)

			want := clients.Convertx509toResponse(&clients.Options{}, "algorithms.test", cert, false).PublicKeyAlgorithm
			require.Equal(t, "ML-DSA", want)
			got := ztls.ConvertCertificateToResponse(&clients.Options{}, "algorithms.test", zcert).PublicKeyAlgorithm
			require.Equal(t, want, got)
		})
	}
}
