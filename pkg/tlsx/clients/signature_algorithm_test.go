package clients

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	jsoniter "github.com/json-iterator/go"
	"github.com/stretchr/testify/assert"
)

func TestConvertx509toResponseSignatureAlgorithm(t *testing.T) {
	unknownOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	unknownAlgorithm, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: unknownOID})
	if !assert.NoError(t, err) {
		return
	}

	tests := []struct {
		name                  string
		algorithm             x509.SignatureAlgorithm
		rawSignatureAlgorithm []byte
		want                  string
	}{
		{name: "classical", algorithm: x509.SHA256WithRSA, want: "SHA256-RSA"},
		{name: "RSA-PSS", algorithm: x509.SHA256WithRSAPSS, want: "SHA256-RSAPSS"},
		{name: "Ed25519", algorithm: x509.PureEd25519, want: "Ed25519"},
		{name: "ML-DSA-44", algorithm: x509.MLDSA44, want: "ML-DSA-44"},
		{name: "ML-DSA-65", algorithm: x509.MLDSA65, want: "ML-DSA-65"},
		{name: "ML-DSA-87", algorithm: x509.MLDSA87, want: "ML-DSA-87"},
		{name: "unknown algorithm uses OID", algorithm: x509.UnknownSignatureAlgorithm, rawSignatureAlgorithm: unknownAlgorithm, want: unknownOID.String()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cert := &x509.Certificate{
				SignatureAlgorithm:    test.algorithm,
				RawSignatureAlgorithm: test.rawSignatureAlgorithm,
			}
			response := Convertx509toResponse(&Options{}, "example.com", cert, false)
			assert.Equal(t, test.want, response.SignatureAlgorithm)

			data, err := jsoniter.Marshal(&Response{CertificateResponse: response})
			if !assert.NoError(t, err) {
				return
			}
			var output map[string]any
			if !assert.NoError(t, jsoniter.Unmarshal(data, &output)) {
				return
			}
			assert.Equal(t, test.want, output["signature_algorithm"])
		})
	}
}
