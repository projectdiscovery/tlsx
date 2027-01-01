package clients

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetUniqueDomainsFromCertSkipsIPAddresses(t *testing.T) {
	sans := []string{"example.com", "192.0.2.1"}
	for _, commonName := range []string{"192.0.2.1", "2001:db8::1", "example.com"} {
		cert := &CertificateResponse{SubjectCN: commonName, SubjectAN: sans}
		require.Equal(t, []string{"example.com"}, GetUniqueDomainsFromCert(cert), "common name %q", commonName)
	}
	cert := &CertificateResponse{SubjectCN: "*.example.org", SubjectAN: sans}
	require.ElementsMatch(t, []string{"example.com", "example.org"}, GetUniqueDomainsFromCert(cert))
}
