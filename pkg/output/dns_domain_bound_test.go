package output

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func domains(count int) []string {
	names := make([]string, 0, count)
	for i := 0; i < count; i++ {
		names = append(names, fmt.Sprintf("host-%04d.example.com", i))
	}
	return names
}

// A certificate decides how many names it carries, and -dns prints one line for
// each of them, so the certificate would otherwise decide how much output one
// input line produces. Measured on a server presenting a certificate with 1,000
// names: 1,001 lines for one input line.
func TestStandardWriterBoundsDomainsPerHost(t *testing.T) {
	globalDedupe.Clear()
	t.Cleanup(func() { globalDedupe.Clear() })

	outPath := filepath.Join(t.TempDir(), "out.txt")
	writer, err := New(&clients.Options{DisplayDns: true, OutputFile: outPath})
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })

	names := domains(250)
	require.NoError(t, writer.Write(&clients.Response{
		Host:                "many.example.com",
		CertificateResponse: &clients.CertificateResponse{Domains: names},
	}))

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	lines := splitLines(data)
	require.Len(t, lines, maxPrintedDomains, "the printed list stops at the bound")
	require.Equal(t, names[:maxPrintedDomains], lines, "the names kept are the first of the sorted list")
}

// The domains of a certificate come from a map, so without sorting the same
// certificate prints a different order on every run and the bound keeps a
// different hundred names.
func TestStandardWriterPrintsDomainsInOrder(t *testing.T) {
	globalDedupe.Clear()
	t.Cleanup(func() { globalDedupe.Clear() })

	outPath := filepath.Join(t.TempDir(), "out.txt")
	writer, err := New(&clients.Options{DisplayDns: true, OutputFile: outPath})
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })

	names := []string{"c.example.com", "a.example.com", "b.example.com"}
	require.NoError(t, writer.Write(&clients.Response{
		Host:                "host.example.com",
		CertificateResponse: &clients.CertificateResponse{Domains: names},
	}))

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	require.Equal(t, sorted, splitLines(data))
}

func TestDomainNotice(t *testing.T) {
	require.Empty(t, domainNotice("host.example.com", 100, 100), "nothing left out, nothing to say")
	require.Empty(t, domainNotice("host.example.com", 40, 40))
	require.Equal(t,
		"host.example.com: certificate lists 1000 domains not printed before, showing the first 100",
		domainNotice("host.example.com", 1000, 100))
}

// splitLines reads the written file back as lines, whatever the platform ends
// its lines with.
func splitLines(data []byte) []string {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

// A name the bound left out is not recorded as printed, so a later host that
// lists it still prints it. The bound is on what one host prints, not on what
// the run may print.
func TestStandardWriterKeepsNamesCutByTheBound(t *testing.T) {
	globalDedupe.Clear()
	t.Cleanup(func() { globalDedupe.Clear() })

	outPath := filepath.Join(t.TempDir(), "out.txt")
	writer, err := New(&clients.Options{DisplayDns: true, OutputFile: outPath})
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })

	names := domains(250)
	cut := names[150]
	require.NoError(t, writer.Write(&clients.Response{
		Host:                "first.example.com",
		CertificateResponse: &clients.CertificateResponse{Domains: names},
	}))
	require.NoError(t, writer.Write(&clients.Response{
		Host:                "second.example.com",
		CertificateResponse: &clients.CertificateResponse{Domains: []string{cut}},
	}))

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Contains(t, splitLines(data), cut, "the name the first host's bound left out is printed for the host that lists it next")
}
