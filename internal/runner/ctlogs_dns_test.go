package runner

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/ctlogs"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// The text output of -dns prints the domains of a response and nothing else,
// so without them -ctl -dns streams certificates and never prints a line.
func TestCTLogResponseListsDomainsWithDNS(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com", "*.example.com", "www.example.com"},
	}
	meta := ctlogs.EntryMeta{SourceDesc: "Test Log"}

	withDNS := &Runner{options: &clients.Options{DisplayDns: true}}
	require.ElementsMatch(t, []string{"example.com", "www.example.com"}, withDNS.ctLogResponse(cert, meta).Domains)

	withoutDNS := &Runner{options: &clients.Options{}}
	require.Empty(t, withoutDNS.ctLogResponse(cert, meta).Domains)

	require.Nil(t, withDNS.ctLogResponse(&x509.Certificate{SerialNumber: big.NewInt(1)}, meta), "no hostname")
}
