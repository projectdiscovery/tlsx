package tls

import (
	stdtls "crypto/tls"
	"testing"
)

// The ECDSA ChaCha20 name pointed at the RSA suite, so asking for it offered,
// and reported, the wrong cipher.
func TestECDSAChaChaCipherName(t *testing.T) {
	got := tlsCiphers["TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305"]
	if got != stdtls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 {
		t.Fatalf("maps to %s", stdtls.CipherSuiteName(got))
	}
}
