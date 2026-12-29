package clients

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func longName(components int, value string) string {
	parts := make([]string, 0, components)
	for i := 0; i < components; i++ {
		parts = append(parts, "O="+value)
	}
	return strings.Join(parts, ", ")
}

func manyValues(count int, value string) []string {
	values := make([]string, 0, count)
	for i := 0; i < count; i++ {
		values = append(values, value)
	}
	return values
}

// A subject can carry thousands of components inside the 256 KiB a handshake
// allows, and the name is printed for the host.
func TestBoundNameKeepsTheFirstComponents(t *testing.T) {
	name := longName(400, "organisation")
	kept, total := BoundName(name)

	require.Equal(t, utf8.RuneCountInString(name), total, "the name the certificate carried is reported")
	require.LessOrEqual(t, utf8.RuneCountInString(kept), MaxNameLength)
	require.True(t, strings.HasSuffix(kept, "O=organisation,"), "the cut falls on a component boundary, not mid value")
	require.NotContains(t, kept, "organisationO=", "no component is cut in half")
}

func TestBoundNameKeepsAShortNameWhole(t *testing.T) {
	name := "CN=example.com, O=Example, C=US"
	kept, total := BoundName(name)
	require.Equal(t, name, kept)
	require.Equal(t, utf8.RuneCountInString(name), total)
}

// A value can carry an escaped comma; cutting right after the backslash leaves
// a rendered name that ends in a broken escape.
func TestBoundNameLeavesNoDanglingEscape(t *testing.T) {
	name := "CN=" + strings.Repeat("a", 508) + `\,rest`
	kept, total := BoundName(name)
	require.Greater(t, total, utf8.RuneCountInString(kept))
	require.False(t, strings.HasSuffix(kept, `\`), "the kept name does not end in the escape of a character it dropped")
}

// The renderer escapes more than the comma, so the guard has to drop the
// backslash whatever character it would have escaped: with an escaped plus, the
// cut lands right after the backslash and the kept name would end in it.
func TestBoundNameDropsATrailingEscapeOfAnyCharacter(t *testing.T) {
	name := "CN=" + strings.Repeat("a", 508) + `\+rest`
	kept, total := BoundName(name)
	require.Greater(t, total, utf8.RuneCountInString(kept))
	require.False(t, strings.HasSuffix(kept, `\`), "the kept name does not end in the escape of a character it dropped")
	require.True(t, strings.HasSuffix(kept, "a"), "the cut stops at the last character of the value")
}

// A parsed name can carry a byte that is not valid UTF-8, and the cut has to
// fall on a boundary of the bytes that are there rather than on a width the
// byte would have had if it were a valid rune. The invalid byte sits inside the
// kept prefix on purpose: the expected text keeps it.
func TestBoundNameCutsAnInvalidByteOnItsOwnBoundary(t *testing.T) {
	name := "CN=" + strings.Repeat("a", 508) + "\xff" + "x"
	kept, total := BoundName(name)
	require.Greater(t, total, MaxNameLength)
	require.Equal(t, name[:MaxNameLength], kept, "the cut keeps the invalid byte and stops at 512 bytes")
}

func TestBoundNameListKeepsTheFirstValues(t *testing.T) {
	values := manyValues(20, "Example Inc")
	kept, total := BoundNameList(values)
	require.Equal(t, 20, total)
	require.Len(t, kept, MaxNameListLength)
	require.Equal(t, values[:MaxNameListLength], kept)
}

// Every converter calls this one helper, so the names it bounds are the names
// all three backends record.
func TestBoundCertificateNamesBoundsEveryName(t *testing.T) {
	names := &CertificateNames{
		SubjectDN:  longName(400, "subject"),
		IssuerDN:   longName(400, "issuer"),
		SubjectCN:  strings.Repeat("s", 4000),
		IssuerCN:   strings.Repeat("i", 4000),
		SubjectOrg: manyValues(20, "Subject Org"),
		IssuerOrg:  manyValues(20, "Issuer Org"),
		Emails:     manyValues(20, "person@example.com"),
	}
	BoundCertificateNames("host.example.com", names)

	for field, value := range map[string]string{
		"subject name":        names.SubjectDN,
		"issuer name":         names.IssuerDN,
		"subject common name": names.SubjectCN,
		"issuer common name":  names.IssuerCN,
	} {
		require.LessOrEqual(t, utf8.RuneCountInString(value), MaxNameLength, "%s is bounded", field)
	}
	require.Len(t, names.SubjectOrg, MaxNameListLength)
	require.Len(t, names.IssuerOrg, MaxNameListLength)
	require.Len(t, names.Emails, MaxNameListLength)
}

func TestConvertx509toResponseBoundsNames(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   strings.Repeat("s", 4000),
			Organization: manyValues(20, "Subject Org"),
		},
		Issuer: pkix.Name{
			CommonName:   strings.Repeat("i", 4000),
			Organization: manyValues(20, "Issuer Org"),
		},
		EmailAddresses: manyValues(20, "person@example.com"),
		DNSNames:       []string{"host.example.com"},
	}
	response := Convertx509toResponse(&Options{}, "host.example.com", cert, false)

	require.LessOrEqual(t, utf8.RuneCountInString(response.SubjectCN), MaxNameLength)
	require.LessOrEqual(t, utf8.RuneCountInString(response.IssuerCN), MaxNameLength)
	require.LessOrEqual(t, utf8.RuneCountInString(response.SubjectDN), MaxNameLength)
	require.LessOrEqual(t, utf8.RuneCountInString(response.IssuerDN), MaxNameLength)
	require.Len(t, response.SubjectOrg, MaxNameListLength)
	require.Len(t, response.IssuerOrg, MaxNameListLength)
	require.Len(t, response.Emails, MaxNameListLength)
}

// With -dns the domains come from the name the certificate carried, not from the
// value the record prints: a cut common name must not shorten the host list.
func TestConvertx509toResponseKeepsTheWholeCommonNameInDomains(t *testing.T) {
	commonName := strings.Repeat("d", 4000)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		Issuer:       pkix.Name{CommonName: "Example CA"},
	}
	response := Convertx509toResponse(&Options{DisplayDns: true}, "host.example.com", cert, false)

	require.LessOrEqual(t, utf8.RuneCountInString(response.SubjectCN), MaxNameLength, "the printed name is bounded")
	require.Contains(t, response.Domains, commonName, "the domains come from the name the certificate carried")
}
