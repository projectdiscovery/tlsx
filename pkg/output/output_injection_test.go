package output

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// A certificate is chosen by the target, so its fields cannot end the line they
// are printed on or drive the terminal: a newline forges another result line and
// an escape sequence writes to the terminal.
func TestCertificateFieldsPrintOnOneLine(t *testing.T) {
	const forged = "evil.example\nvictim.example [admin]\x1b[31m"
	cert := &clients.CertificateResponse{SubjectCN: forged}

	response := &clients.Response{Host: "127.0.0.1", Port: "443", ProbeStatus: true, CertificateResponse: cert}

	writer, err := New(&clients.Options{NoColor: true, CN: true})
	require.NoError(t, err)
	line, err := writer.(*StandardWriter).formatStandard(response)
	require.NoError(t, err)
	require.Equal(t, 1, lineCount(line), "one result prints one line: %q", string(line))
	require.NotContains(t, string(line), "\x1b", "an escape sequence does not reach the terminal")
	require.Contains(t, string(line), "victim.example [admin]", "the text is kept, on the same line")

	respOnly, err := New(&clients.Options{NoColor: true, CN: true, RespOnly: true})
	require.NoError(t, err)
	bare, err := respOnly.(*StandardWriter).formatStandard(response)
	require.NoError(t, err)
	require.Equal(t, 1, lineCount(bare), "the bare-name output is one line: %q", string(bare))
}

// Each name a certificate carries is one line of its own, and a name that holds a
// line break does not become two.
func TestCertificateNamesDoNotForgeLines(t *testing.T) {
	cert := &clients.CertificateResponse{
		SubjectAN: []string{"one.example", "two.example\r\nthree.example", "four.example"},
	}
	response := &clients.Response{Host: "127.0.0.1", Port: "443", ProbeStatus: true, CertificateResponse: cert}

	writer, err := New(&clients.Options{NoColor: true, SAN: true, RespOnly: true})
	require.NoError(t, err)
	out, err := writer.(*StandardWriter).formatStandard(response)
	require.NoError(t, err)
	require.Equal(t, len(cert.SubjectAN), lineCount(out), "one line per name: %q", string(out))
}

// lineCount counts the lines a formatted result ends up as.
func lineCount(data []byte) int {
	return strings.Count(strings.TrimSuffix(string(data), "\n"), "\n") + 1
}

// An ordinary name is printed unchanged, so the sanitiser does not touch what a
// real certificate carries.
func TestCertificateFieldsKeepOrdinaryText(t *testing.T) {
	require.Equal(t, "www.example.com", sanitizeOutputText("www.example.com"))
	require.Equal(t, "münchen.example", sanitizeOutputText("münchen.example"))
	require.Equal(t, "例え.example", sanitizeOutputText("例え.example"))
	require.Equal(t, "a b", sanitizeOutputText("a\nb"))
	require.Equal(t, "a b", sanitizeOutputText("a\tb"))
	require.Equal(t, "a b", sanitizeOutputText("a\u202eb"))
}

// The subject organisation, the negotiated protocol and the -dns domain list are
// chosen by the target as well, so each prints on one line.
func TestOtherTargetFieldsPrintOnOneLine(t *testing.T) {
	cert := &clients.CertificateResponse{SubjectOrg: []string{"Acme\nhost.example:443 [x]\x1b[31m"}}
	response := &clients.Response{Host: "127.0.0.1", Port: "443", ProbeStatus: true, CertificateResponse: cert, ALPN: "h2\r\nhost.example:443\x1b[31m"}

	writer, err := New(&clients.Options{NoColor: true, SO: true, NegotiatedProtocol: true})
	require.NoError(t, err)
	line, err := writer.(*StandardWriter).formatStandard(response)
	require.NoError(t, err)
	require.Equal(t, 1, lineCount(line), "one result prints one line: %q", string(line))
	require.NotContains(t, string(line), "\x1b")

	dnsCert := &clients.CertificateResponse{Domains: []string{"dns-one.example", "dns-two.example\ndns-forged.example"}}
	dns, err := New(&clients.Options{NoColor: true, DisplayDns: true})
	require.NoError(t, err)
	out, err := dns.(*StandardWriter).formatStandard(&clients.Response{Host: "127.0.0.1", Port: "443", ProbeStatus: true, CertificateResponse: dnsCert})
	require.NoError(t, err)
	require.Equal(t, len(dnsCert.Domains), lineCount(out), "one line per domain: %q", string(out))
}
