package clients

import (
	"unicode/utf8"

	"github.com/projectdiscovery/gologger"
)

// MaxNameLength bounds one rendered name kept for a certificate: the subject
// and issuer distinguished names and their common names. A subject can carry
// thousands of components inside the 256 KiB a TLS handshake allows, and every
// backend prints the name for the host, so the certificate would otherwise
// decide how much output a host costs. A name of a few components is well under
// this.
const MaxNameLength = 512

// MaxNameListLength bounds the organization and email lists taken from one
// certificate for the same reason. A certificate normally carries one or two.
const MaxNameListLength = 8

// CertificateNames groups the names a converter takes from one certificate, so
// the three backends bound them the same way in one call instead of each
// deciding which names to bound.
type CertificateNames struct {
	SubjectDN  string
	IssuerDN   string
	SubjectCN  string
	IssuerCN   string
	SubjectOrg []string
	IssuerOrg  []string
	Emails     []string
}

// BoundCertificateNames applies the name bounds in place and reports every name
// it had to cut, so a shortened name is never printed as if it were the whole
// one. Before this, SubjectCN and IssuerCN were unbounded on every backend, the
// distinguished names were unbounded on two of the three, and the organization
// and email lists were bounded by only one.
func BoundCertificateNames(hostname string, names *CertificateNames) {
	var total int
	names.SubjectDN, total = BoundName(names.SubjectDN)
	reportName(hostname, "characters of subject name", names.SubjectDN, total)
	names.IssuerDN, total = BoundName(names.IssuerDN)
	reportName(hostname, "characters of issuer name", names.IssuerDN, total)
	names.SubjectCN, total = BoundName(names.SubjectCN)
	reportName(hostname, "characters of subject common name", names.SubjectCN, total)
	names.IssuerCN, total = BoundName(names.IssuerCN)
	reportName(hostname, "characters of issuer common name", names.IssuerCN, total)

	var listTotal int
	names.SubjectOrg, listTotal = BoundNameList(names.SubjectOrg)
	reportNameList(hostname, "organizations of the subject", len(names.SubjectOrg), listTotal)
	names.IssuerOrg, listTotal = BoundNameList(names.IssuerOrg)
	reportNameList(hostname, "organizations of the issuer", len(names.IssuerOrg), listTotal)
	names.Emails, listTotal = BoundNameList(names.Emails)
	reportNameList(hostname, "email addresses", len(names.Emails), listTotal)
}

// BoundName keeps the first MaxNameLength characters of a rendered name and
// reports the length the name had, so the caller can say what it left out. The
// cut falls on a component boundary when the name has one before the bound, so
// a truncated name stays readable.
func BoundName(name string) (string, int) {
	total := utf8.RuneCountInString(name)
	if total <= MaxNameLength {
		return name, total
	}
	cut, kept, boundary := 0, 0, 0
	for index := 0; index < len(name) && kept < MaxNameLength; {
		// decode the rune rather than ranging: a name a backend hands us can
		// carry a byte that is not valid UTF-8, and the cut has to fall on a
		// boundary of the bytes that are there, not on a width the rune would
		// have had if it were valid
		r, size := utf8.DecodeRuneInString(name[index:])
		if r == ',' && !escapedAt(name, index) {
			boundary = index + size
		}
		cut = index + size
		index += size
		kept++
	}
	if boundary > 0 && boundary <= cut {
		cut = boundary
	}
	// Do not leave the backslash that escapes the next character at the end of
	// the kept text: with no component boundary before the bound the cut can
	// land right after it, and the rendered name would end in a broken escape.
	// The renderer escapes more than the comma, so the kept text ends in a
	// broken escape whenever it ends in an odd number of backslashes.
	if cut < len(name) && trailingBackslashes(name[:cut])%2 == 1 {
		cut--
	}
	return name[:cut], total
}

// trailingBackslashes counts the backslashes a rendered name ends with.
func trailingBackslashes(name string) int {
	backslashes := 0
	for i := len(name) - 1; i >= 0 && name[i] == 0x5c; i-- {
		backslashes++
	}
	return backslashes
}

// escapedAt reports whether the byte at index is escaped by the backslash the
// renderer puts before a comma inside a value.
func escapedAt(name string, index int) bool {
	backslashes := 0
	for i := index - 1; i >= 0 && name[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

// BoundNameList keeps the first MaxNameListLength values and reports how many
// there were.
func BoundNameList(values []string) ([]string, int) {
	if len(values) <= MaxNameListLength {
		return values, len(values)
	}
	return values[:MaxNameListLength], len(values)
}

// reportName says when a name was cut, counting the characters kept rather than
// the bytes: a name in a multi-byte script has more bytes than characters, and
// comparing bytes with the character total would hide the cut.
func reportName(hostname, field, kept string, total int) {
	if count := utf8.RuneCountInString(kept); count < total {
		gologger.Info().Msgf("%q: kept %d of %d %s", hostname, count, total, field)
	}
}

func reportNameList(hostname, field string, kept, total int) {
	if kept < total {
		gologger.Info().Msgf("%q: kept %d of %d %s", hostname, kept, total, field)
	}
}
