package ztls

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
	"github.com/stretchr/testify/require"
	zx509 "github.com/zmap/zcrypto/x509"
)

func TestConvertCertificateToResponseAlgorithms(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ztls.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := zx509.ParseCertificate(der)
	require.NoError(t, err)

	response := ConvertCertificateToResponse(&clients.Options{}, "ztls.test", cert)
	require.NotNil(t, response)
	require.Equal(t, "ECDSA", response.PublicKeyAlgorithm)
	require.Equal(t, 256, response.PublicKeyBits)
	require.Equal(t, "ECDSA-SHA256", response.SignatureAlgorithm)
}
