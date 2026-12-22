package runner

import (
	"strings"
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
	require.ErrorContains(t, runner.validateOptions(), "could not read resolvers file")
}

// Test_ValidateOptions_ResolverListEntries covers entries as the flag hands
// them over: lines read from a resolver file are not trimmed or stripped of
// comments, and comma separated values can carry padding too.
func Test_ValidateOptions_ResolverListEntries(t *testing.T) {
	for _, resolvers := range [][]string{
		{"# cloudflare", "1.1.1.1"},
		{"1.1.1.1 "},
		{"1.1.1.1", " 8.8.8.8"},
		{"1.1.1.1 # primary"},
	} {
		options := &clients.Options{Inputs: []string{"example.com"}, Resolvers: resolvers}
		runner := &Runner{options: options, hasStdinSet: true}
		require.NoError(t, runner.validateOptions(), "%v", resolvers)
	}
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
		"dns.google.",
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
		"tcp:dns.conf",
		"tcp:dns.conf:53",
		"dot:dns.conf",
		"udp:1.1.1.1",
		"tcp:1.1.1.1:53",
		"dot:1.1.1.1:853",
		"doh:https://cloudflare-dns.com/dns-query",
		"doh:https://cloudflare-dns.com/dns-query:jsonapi",
		"doh:https://cloudflare-dns.com/dns-query:get",
		"doh:https://cloudflare-dns.com/dns-query:post",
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
		"-bad.example",
		"bad..example",
		strings.Repeat("a", 64) + ".example",
		strings.Repeat("a.", 127) + "example",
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

// Test_ValidateOptions_ResolverNormalized covers what the dialer is handed:
// comments, padding and blank lines are removed, not just tolerated.
func Test_ValidateOptions_ResolverNormalized(t *testing.T) {
	options := &clients.Options{
		Inputs:    []string{"example.com"},
		Resolvers: []string{"# cloudflare", " 1.1.1.1", "8.8.8.8 # google", "  ", "9.9.9.9"},
	}
	runner := &Runner{options: options, hasStdinSet: true}
	require.NoError(t, runner.validateOptions())
	require.Equal(t, []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}, []string(options.Resolvers))
}

// Test_ValidateOptions_ResolverNoUsableEntry covers a list made only of
// comments or blanks, which would otherwise fall back to the default resolvers.
func Test_ValidateOptions_ResolverNoUsableEntry(t *testing.T) {
	for _, resolvers := range [][]string{{"# comment only"}, {"# a", " "}} {
		options := &clients.Options{Inputs: []string{"example.com"}, Resolvers: resolvers}
		runner := &Runner{options: options, hasStdinSet: true}
		require.ErrorContains(t, runner.validateOptions(), "at least one resolver", "%v", resolvers)
	}
}

// Test_ValidateOptions_ResolverFileWithHash covers an unreadable list file
// whose name has a hash, which comment stripping would cut to a valid host.
func Test_ValidateOptions_ResolverFileWithHash(t *testing.T) {
	for _, path := range []string{"resolvers#prod.txt", "/etc/resolvers#prod.txt"} {
		options := &clients.Options{Inputs: []string{"example.com"}, Resolvers: []string{path}}
		runner := &Runner{options: options, hasStdinSet: true}
		require.ErrorContains(t, runner.validateOptions(), "could not read resolvers file", path)
	}
}
