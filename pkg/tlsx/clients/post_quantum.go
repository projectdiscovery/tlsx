package clients

import "strings"

const (
	// PostQuantumPure marks cryptography built only on post-quantum algorithms
	PostQuantumPure = "pq"
	// PostQuantumHybrid marks a key exchange combining a classical and a post-quantum algorithm
	PostQuantumHybrid = "hybrid"
	// PostQuantumClassical marks cryptography a quantum computer could break
	PostQuantumClassical = "classical"
)

const (
	mlKEM = "MLKEM"
	mlDSA = "ML-DSA"
)

// PostQuantum is the post-quantum readiness of a connection. A part is left
// empty when the scan mode did not report what it is derived from.
type PostQuantum struct {
	// KeyExchange classifies the negotiated key exchange group
	KeyExchange string `json:"key_exchange,omitempty"`
	// Certificate classifies the leaf certificate
	Certificate string `json:"certificate,omitempty"`
}

// ClassifyPostQuantum returns the post-quantum readiness of a response, or
// nil when it holds nothing to classify.
func ClassifyPostQuantum(response *Response) *PostQuantum {
	if response == nil {
		return nil
	}
	postQuantum := PostQuantum{KeyExchange: classifyKeyExchange(response.KeyExchange)}
	if response.CertificateResponse != nil {
		postQuantum.Certificate = classifyCertificate(response.CertificateResponse)
	}
	if postQuantum == (PostQuantum{}) {
		return nil
	}
	return &postQuantum
}

func classifyKeyExchange(group string) string {
	switch {
	case group == "":
		return ""
	case strings.HasPrefix(group, mlKEM):
		return PostQuantumPure
	case strings.Contains(group, mlKEM):
		return PostQuantumHybrid
	default:
		return PostQuantumClassical
	}
}

// classifyCertificate needs both the key and the issuer signature to be
// post-quantum: a forged signature defeats the certificate whatever its key.
func classifyCertificate(cert *CertificateResponse) string {
	switch {
	case cert.PublicKeyAlgorithm == "" || cert.SignatureAlgorithm == "":
		return ""
	case strings.HasPrefix(cert.PublicKeyAlgorithm, mlDSA) && strings.HasPrefix(cert.SignatureAlgorithm, mlDSA):
		return PostQuantumPure
	default:
		return PostQuantumClassical
	}
}
