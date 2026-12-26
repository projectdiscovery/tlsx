package assets

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func generateTestCertPEM(t *testing.T, commonName string) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseCertificatesMalformedDoesNotHang(t *testing.T) {
	t.Parallel()

	malformed := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-valid-der")})
	emptyCertBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nil})
	valid := generateTestCertPEM(t, "valid-after-malformed")

	t.Run("only malformed block", func(t *testing.T) {
		t.Parallel()

		certs, err := ParseCertificates(malformed)
		require.Error(t, err)
		require.Empty(t, certs)
	})

	t.Run("malformed block followed by valid certificate", func(t *testing.T) {
		t.Parallel()

		stream := append(append([]byte{}, malformed...), valid...)
		certs, err := ParseCertificates(stream)
		require.Error(t, err)
		require.Len(t, certs, 1)
		require.Equal(t, "valid-after-malformed", certs[0].Subject.CommonName)
	})

	t.Run("multiple malformed blocks followed by valid certificate", func(t *testing.T) {
		t.Parallel()

		var stream []byte
		stream = append(stream, malformed...)
		stream = append(stream, emptyCertBlock...)
		stream = append(stream, valid...)

		certs, err := ParseCertificates(stream)
		require.Error(t, err)
		require.Len(t, certs, 1)
		require.Equal(t, "valid-after-malformed", certs[0].Subject.CommonName)
	})

	t.Run("truncated trailing certificate returns error", func(t *testing.T) {
		t.Parallel()

		truncated := append(append([]byte{}, valid...), []byte("-----BEGIN CERTIFICATE-----\nMIIBIjANBgkq")...)
		certs, err := ParseCertificates(truncated)
		require.Error(t, err)
		require.Len(t, certs, 1)
	})

	t.Run("corrupted base64 certificate block returns error", func(t *testing.T) {
		t.Parallel()

		badB64 := []byte("-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n")
		stream := append(append([]byte{}, badB64...), valid...)
		certs, err := ParseCertificates(stream)
		require.Error(t, err)
		require.Len(t, certs, 1)
	})
}

func TestParseCertificatesNonCertificateAndEmpty(t *testing.T) {
	t.Parallel()

	otherBlock := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("dummy-key")})
	valid := generateTestCertPEM(t, "valid-after-non-cert")

	cases := []struct {
		name      string
		input     []byte
		wantCount int
	}{
		{name: "nil input", input: nil, wantCount: 0},
		{name: "empty input", input: []byte{}, wantCount: 0},
		{name: "non-PEM text", input: []byte("<html>not a pem bundle</html>"), wantCount: 0},
		{name: "non-CERTIFICATE PEM block", input: otherBlock, wantCount: 0},
		{name: "non-CERTIFICATE block before valid cert", input: append(append([]byte{}, otherBlock...), valid...), wantCount: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			certs, err := ParseCertificates(tc.input)
			require.NoError(t, err)
			require.Len(t, certs, tc.wantCount)
		})
	}
}

func TestEmbeddedRootCertsPopulated(t *testing.T) {
	t.Parallel()

	require.NotEmpty(t, RootCerts, "embedded root-certs.pem should populate RootCerts on init")
	require.True(t, IsRootCert(RootCerts[0]))

	parsed, err := ParseCertificates([]byte(rootCertDataBin))
	require.NoError(t, err)
	require.Len(t, parsed, len(RootCerts))
}
