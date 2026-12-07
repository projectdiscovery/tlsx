package clients

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"

	zrsa "github.com/zmap/zcrypto/rsa"
	zx509 "github.com/zmap/zcrypto/x509"
)

// AlgorithmName returns the name of a certificate public key or signature
// algorithm, and an empty string for one the parser did not recognise.
// crypto/x509 and zcrypto share the same names for the algorithms both
// understand, but zcrypto predates ML-DSA, so ztls scans report an empty
// algorithm for ML-DSA certificates where ctls scans report ML-DSA.
func AlgorithmName[T interface {
	~int
	String() string
}](algorithm T) string {
	if algorithm == 0 {
		return ""
	}
	return algorithm.String()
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
