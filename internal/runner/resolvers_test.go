package runner

import (
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// Test_ValidateOptions_ResolverFile covers -r given a path that cannot be read.
// The flag is a file-or-list value, so a path that does not exist arrives as
// the literal path: without a check it is handed to the dialer as a resolver,
// dropped there, and the scan quietly runs on the default resolvers.
func Test_ValidateOptions_ResolverFile(t *testing.T) {
	options := &clients.Options{
		Inputs:    []string{"example.com"},
		Resolvers: []string{"/nonexistent/resolvers.txt"},
	}
	runner := &Runner{options: options, hasStdinSet: true}
	require.Error(t, runner.validateOptions(), "an unreadable resolvers file must be reported")
}

// Test_ValidateOptions_ResolverValue covers the resolver values the dialer
// accepts, which have to keep working, and the ones no query can use, which
// used to be dropped silently.
func Test_ValidateOptions_ResolverValue(t *testing.T) {
	for _, resolver := range []string{
		"1.1.1.1",
		"1.1.1.1:53",
		"8.8.8.8:5353",
		"2001:4860:4860::8888",
		"[2001:4860:4860::8888]",
		"[2001:4860:4860::8888]:53",
		"dns.google",
		"dns.google:53",
		"localhost",
		"unbound",
		"nonsense",
		"[fe80::1%1]:53",
		"[fe80::1%1]",
		"doh:https://cloudflare-dns.com:8443/dns-query",
		"fe80::1%1",
		"fe80::1%eth0.conf",
		"udp:dns.conf",
		"tcp:dns.conf:53",
		"dot:dns.conf",
		"udp:1.1.1.1",
		"tcp:1.1.1.1:53",
		"dot:1.1.1.1:853",
		"doh:https://cloudflare-dns.com/dns-query",
		"doh:https://cloudflare-dns.com/dns-query:jsonapi",
	} {
		options := &clients.Options{Inputs: []string{"example.com"}, Resolvers: []string{resolver}}
		runner := &Runner{options: options, hasStdinSet: true}
		require.NoError(t, runner.validateOptions(), resolver)
	}

	for _, resolver := range []string{
		"8.8.8.8:",
		"1.1.1.1:99999",
		"1.1.1.1:abc",
		"!!!:53",
		"tcp:",
		"doh:not-a-url",
		"doh:ftp://cloudflare-dns.com/dns-query",
		"doh:https://127.0.0.1:99999/dns-query",
		"[nonsense]",
		"1.1.1.1%1",
		"[1.1.1.1%1]:53",
		"resolvers.txt",
		"dns.conf",
		"doh:http://:8053/dns-query",
	} {
		options := &clients.Options{Inputs: []string{"example.com"}, Resolvers: []string{resolver}}
		runner := &Runner{options: options, hasStdinSet: true}
		require.Error(t, runner.validateOptions(), resolver)
	}
}
