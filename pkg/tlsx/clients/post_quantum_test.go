package clients

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClassifyPostQuantum(t *testing.T) {
	cert := func(publicKey, signature string) *CertificateResponse {
		return &CertificateResponse{PublicKeyAlgorithm: publicKey, SignatureAlgorithm: signature}
	}
	tests := []struct {
		name  string
		group string
		cert  *CertificateResponse
		want  *PostQuantum
	}{
		{"nothing to classify", "", nil, nil},
		{"hybrid x25519", "X25519MLKEM768", cert("ECDSA", "ECDSA-SHA256"), &PostQuantum{KeyExchange: PostQuantumHybrid, Certificate: PostQuantumClassical}},
		{"hybrid nist curve", "SecP384r1MLKEM1024", nil, &PostQuantum{KeyExchange: PostQuantumHybrid}},
		{"pure ml-kem", "MLKEM1024", nil, &PostQuantum{KeyExchange: PostQuantumPure}},
		{"classical", "X25519", cert("RSA", "SHA256-RSA"), &PostQuantum{KeyExchange: PostQuantumClassical, Certificate: PostQuantumClassical}},
		{"group not reported by the engine", "", cert("RSA", "SHA256-RSA"), &PostQuantum{Certificate: PostQuantumClassical}},
		{"ml-dsa certificate", "", cert("ML-DSA", "ML-DSA-65"), &PostQuantum{Certificate: PostQuantumPure}},
		{"ml-dsa certificate as named in ztls scans", "", cert("MLDSA65", "ML-DSA-65"), &PostQuantum{Certificate: PostQuantumPure}},
		{"ml-dsa key signed by a classical issuer", "", cert("ML-DSA", "ECDSA-SHA384"), &PostQuantum{Certificate: PostQuantumClassical}},
		{"certificate algorithms unknown", "X25519", cert("", ""), &PostQuantum{KeyExchange: PostQuantumClassical}},
		{"signature algorithm reported as an oid", "X25519", cert("ECDSA", "2.16.840.1.101.3.4.3.20"), &PostQuantum{KeyExchange: PostQuantumClassical}},
		{"signature algorithm reported as unknown", "X25519", cert("ECDSA", "unknown"), &PostQuantum{KeyExchange: PostQuantumClassical}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := &Response{CertificateResponse: tt.cert}
			response.KeyExchange = tt.group
			require.Equal(t, tt.want, ClassifyPostQuantum(response))
		})
	}

	require.Nil(t, ClassifyPostQuantum(nil))
}
