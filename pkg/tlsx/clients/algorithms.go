package clients

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"strings"

	zrsa "github.com/zmap/zcrypto/rsa"
	zx509 "github.com/zmap/zcrypto/x509"
)

// AlgorithmName returns the name of a certificate public key or signature
// algorithm, and an empty string for one the parser did not recognise.
// crypto/x509 and zcrypto share the same names for the classical algorithms,
// but spell ML-DSA differently; see PublicKeyAlgorithmName.
func AlgorithmName[T interface {
	~int
	String() string
}](algorithm T) string {
	if algorithm == 0 {
		return ""
	}
	return algorithm.String()
}

// PublicKeyAlgorithmName is AlgorithmName for a certificate public key, in
// the crypto/x509 spelling. zcrypto names an ML-DSA key by parameter set
// (MLDSA65) where crypto/x509 says ML-DSA, and the same certificate must not
// be reported differently depending on the engine that scanned it.
func PublicKeyAlgorithmName[T interface {
	~int
	String() string
}](algorithm T) string {
	name := AlgorithmName(algorithm)
	if strings.HasPrefix(name, "MLDSA") {
		return mlDSA
	}
	return name
}

// PublicKeyBits returns the size in bits of an RSA, ECDSA or Ed25519 public
// key, and 0 for any other key type.
func PublicKeyBits(publicKey any) int {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen()
	case *zrsa.PublicKey:
		return key.N.BitLen()
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize
	case *zx509.AugmentedECDSA:
		return PublicKeyBits(key.Pub)
	case ed25519.PublicKey:
		return len(key) * 8
	}
	return 0
}
