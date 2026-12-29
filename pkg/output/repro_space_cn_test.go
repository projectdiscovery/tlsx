package output

import (
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
)

// Reproduces what a certificate with a single-space common name prints.
func TestReproSpaceCommonName(t *testing.T) {
	raw, err := New(&clients.Options{NoColor: true, CN: true})
	if err != nil {
		t.Fatal(err)
	}
	writer := raw.(*StandardWriter)
	out, err := writer.formatStandard(&clients.Response{
		Host:                "space.example",
		Port:                "443",
		CertificateResponse: &clients.CertificateResponse{SubjectCN: " "},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("printed: %q", string(out))
}
