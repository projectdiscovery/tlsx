package clients

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetUniqueDomainsFromCertBlankCommonName(t *testing.T) {
	for _, commonName := range []string{"", " "} {
		cert := &CertificateResponse{SubjectCN: commonName, SubjectAN: []string{"*.example.com"}}
		require.Equal(t, []string{"example.com"}, GetUniqueDomainsFromCert(cert), "common name %q", commonName)
	}
	cert := &CertificateResponse{SubjectCN: "example.org", SubjectAN: []string{"*.example.com"}}
	require.ElementsMatch(t, []string{"example.com", "example.org"}, GetUniqueDomainsFromCert(cert))
}
