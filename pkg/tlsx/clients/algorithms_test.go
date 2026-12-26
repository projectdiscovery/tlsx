package clients

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	zx509 "github.com/zmap/zcrypto/x509"
)

func selfSignedDER(t *testing.T, signer crypto.Signer) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "algorithms.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	require.NoError(t, err)
	return der
}

func TestCertificateAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name          string
		signer        crypto.Signer
		wantPublicKey string
		wantBits      int
		wantSignature string
	}{
		{"rsa 2048", rsaKey, "RSA", 2048, "SHA256-RSA"},
		{"ecdsa p256", p256Key, "ECDSA", 256, "ECDSA-SHA256"},
		{"ecdsa p384", p384Key, "ECDSA", 384, "ECDSA-SHA384"},
		{"ed25519", ed25519Key, "Ed25519", 256, "Ed25519"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der := selfSignedDER(t, tt.signer)

			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			require.Equal(t, tt.wantPublicKey, AlgorithmName(cert.PublicKeyAlgorithm))
			require.Equal(t, tt.wantBits, PublicKeyBits(cert.PublicKey))
			require.Equal(t, tt.wantSignature, AlgorithmName(cert.SignatureAlgorithm))

			response := Convertx509toResponse(&Options{}, "algorithms.test", cert, false)
			require.Equal(t, tt.wantPublicKey, response.PublicKeyAlgorithm)
			require.Equal(t, tt.wantBits, response.PublicKeyBits)
			require.Equal(t, tt.wantSignature, response.SignatureAlgorithm)

			// ztls scans parse with zcrypto, which has its own key types
			zcert, err := zx509.ParseCertificate(der)
			require.NoError(t, err)
			require.Equal(t, tt.wantPublicKey, AlgorithmName(zcert.PublicKeyAlgorithm))
			require.Equal(t, tt.wantBits, PublicKeyBits(zcert.PublicKey))
			require.Equal(t, tt.wantSignature, AlgorithmName(zcert.SignatureAlgorithm))
		})
	}
}

func TestCertificateAlgorithmsUnknown(t *testing.T) {
	require.Empty(t, AlgorithmName(x509.UnknownPublicKeyAlgorithm))
	require.Empty(t, AlgorithmName(x509.UnknownSignatureAlgorithm))
	require.Empty(t, AlgorithmName(zx509.UnknownPublicKeyAlgorithm))
	require.Zero(t, PublicKeyBits(nil))
}

func TestCertificateAlgorithmsMLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der := selfSignedDER(t, key)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, "ML-DSA", AlgorithmName(cert.PublicKeyAlgorithm))
	require.Zero(t, PublicKeyBits(cert.PublicKey))
	require.Equal(t, "ML-DSA-65", AlgorithmName(cert.SignatureAlgorithm))

	response := Convertx509toResponse(&Options{}, "algorithms.test", cert, false)
	require.Equal(t, "ML-DSA", response.PublicKeyAlgorithm)
	require.Zero(t, response.PublicKeyBits)
	require.Equal(t, "ML-DSA-65", response.SignatureAlgorithm)

	// zcrypto spells ML-DSA differently from crypto/x509, which is why ztls
	// reads the signature name through crypto/x509 and the key name through
	// PublicKeyAlgorithmName
	zcert, err := zx509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, "MLDSA65", AlgorithmName(zcert.PublicKeyAlgorithm))
	require.Equal(t, "ML-DSA", PublicKeyAlgorithmName(zcert.PublicKeyAlgorithm))
	require.Equal(t, "MLDSA65", AlgorithmName(zcert.SignatureAlgorithm))
	require.Equal(t, "ML-DSA-65", SignatureAlgorithmFromCertificate(der))
	require.Zero(t, PublicKeyBits(zcert.PublicKey))
}
