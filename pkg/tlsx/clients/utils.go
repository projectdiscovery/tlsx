package clients

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/starttls"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// maxSubjectAN bounds the subject alternative names kept for one certificate and
// printed for it. A certificate can carry about eleven thousand names inside the
// 256 KiB a TLS handshake allows, and tlsx prints one line for each of them, so
// the certificate would otherwise decide how much memory and output a host
// costs. Nothing that reads the certificate is bounded by this: the mismatch and
// wildcard checks work on the parsed names, not on this list.
const maxSubjectAN = 1000

// maxSubjectDN bounds the rendered subject and issuer names kept for one
// certificate. A subject can carry thousands of components inside the 256 KiB a
// TLS handshake allows, and the rendered name is printed for the host, so the
// certificate would otherwise decide how much output a host costs. A name of a
// few components is well under this.
const maxSubjectDN = 512

// maxCertificateList bounds the organization and email lists taken from one
// certificate for the same reason. A certificate normally carries one or two.
const maxCertificateList = 8

// BoundSubjectAN keeps the first maxSubjectAN names and reports how many the
// certificate carries, so the caller can say what it left out.
func BoundSubjectAN(names []string) ([]string, int) {
	return boundStrings(names, maxSubjectAN)
}

func boundStrings(values []string, limit int) ([]string, int) {
	if len(values) <= limit {
		return values, len(values)
	}
	// a copy, so the values left out are not kept alive by the slice's backing
	// array
	kept := make([]string, limit)
	copy(kept, values[:limit])
	return kept, len(values)
}

// BoundSubjectDN keeps the first maxSubjectDN characters of a rendered
// distinguished name and reports the length the name had, so the caller can say
// what it left out. The cut falls on a component boundary when the name has one
// before the bound, so a truncated name stays readable.
func BoundSubjectDN(name string) (string, int) {
	total := utf8.RuneCountInString(name)
	if total <= maxSubjectDN {
		return name, total
	}
	cut, kept, boundary := 0, 0, 0
	for index, r := range name {
		if kept == maxSubjectDN {
			break
		}
		if r == ',' && !escapedAt(name, index) {
			boundary = index + 1
		}
		cut = index + utf8.RuneLen(r)
		kept++
	}
	if boundary > 0 && boundary <= cut {
		cut = boundary
	}
	// Do not leave the backslash that escapes the next character at the end of
	// the kept text: with no component boundary before the bound the cut can
	// land right after it, and the rendered name would end in a broken escape.
	if cut < len(name) && name[cut] == ',' && escapedAt(name, cut) {
		cut--
	}
	return name[:cut], total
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

// ReportSubjectDN says when a subject name was cut, counting the characters
// kept rather than the bytes: a name in a multi-byte script has more bytes than
// characters, and comparing bytes with the character total would hide the cut.
func ReportSubjectDN(hostname, kept string, total int) {
	reportCertificateField(hostname, "characters of subject name", utf8.RuneCountInString(kept), total)
}

// ReportIssuerDN is ReportSubjectDN for the issuer name.
func ReportIssuerDN(hostname, kept string, total int) {
	reportCertificateField(hostname, "characters of issuer name", utf8.RuneCountInString(kept), total)
}

// ReportSubjectAN says when a certificate named more subject alternative names
// than are kept, so a truncated list is never mistaken for the whole one.
func ReportSubjectAN(hostname string, kept []string, total int) {
	reportCertificateField(hostname, "subject alternative names", len(kept), total)
}

// ReportCertificateField says when a certificate carried more of a field than
// is kept, so a truncated value is never mistaken for the whole one.
func ReportCertificateField(hostname, field string, kept, total int) {
	reportCertificateField(hostname, field, kept, total)
}

func reportCertificateField(hostname, field string, kept, total int) {
	if total <= kept {
		return
	}
	gologger.Info().Msgf("%s: certificate carries %d %s, showing the first %d", hostname, total, field, kept)
}

func Convertx509toResponse(options *Options, hostname string, cert *x509.Certificate, showcert bool) *CertificateResponse {
	domainNames := []string{cert.Subject.CommonName}
	domainNames = append(domainNames, cert.DNSNames...)
	// Subject alternative names cover both DNS names and IP addresses. A
	// certificate that is only valid for an IP address has no DNS names at
	// all, so listing DNSNames alone reports it as having no names.
	subjectAN := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	subjectAN = append(subjectAN, cert.DNSNames...)
	subjectAN = append(subjectAN, IPAddressesToStrings(cert.IPAddresses)...)
	subjectAN, subjectANTotal := BoundSubjectAN(subjectAN)
	ReportSubjectAN(hostname, subjectAN, subjectANTotal)
	emails, emailsTotal := boundStrings(cert.EmailAddresses, maxCertificateList)
	ReportCertificateField(hostname, "email addresses", len(emails), emailsTotal)
	subjectOrg, subjectOrgTotal := boundStrings(cert.Subject.Organization, maxCertificateList)
	ReportCertificateField(hostname, "subject organization names", len(subjectOrg), subjectOrgTotal)
	issuerOrg, issuerOrgTotal := boundStrings(cert.Issuer.Organization, maxCertificateList)
	ReportCertificateField(hostname, "issuer organization names", len(issuerOrg), issuerOrgTotal)
	var issuerDNTotal, subjectDNTotal int
	response := &CertificateResponse{
		SubjectAN:          subjectAN,
		Emails:             emails,
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		Expired:            IsExpired(cert.NotAfter),
		SelfSigned:         IsSelfSigned(cert.AuthorityKeyId, cert.SubjectKeyId, cert.DNSNames),
		MisMatched:         IsMisMatchedCert(hostname, append(IPAddressesToStrings(cert.IPAddresses), domainNames...)),
		Revoked:            IsTLSRevoked(options, cert),
		WildCardCert:       IsWildCardCert(domainNames),
		IssuerCN:           cert.Issuer.CommonName,
		IssuerOrg:          issuerOrg,
		SignatureAlgorithm: signatureAlgorithmName(cert),
		SubjectCN:          cert.Subject.CommonName,
		SubjectOrg:         subjectOrg,
		FingerprintHash: CertificateResponseFingerprintHash{
			MD5:    MD5Fingerprint(cert.Raw),
			SHA1:   SHA1Fingerprint(cert.Raw),
			SHA256: SHA256Fingerprint(cert.Raw),
		},
		Serial:             FormatToSerialNumber(cert.SerialNumber),
		PublicKeyAlgorithm: AlgorithmName(cert.PublicKeyAlgorithm),
		PublicKeyBits:      PublicKeyBits(cert.PublicKey),
	}
	response.IssuerDN, issuerDNTotal = BoundSubjectDN(ParseASN1DNSequenceWithZpkixOrDefault(cert.RawIssuer, cert.Issuer.String()))
	ReportIssuerDN(hostname, response.IssuerDN, issuerDNTotal)
	response.SubjectDN, subjectDNTotal = BoundSubjectDN(ParseASN1DNSequenceWithZpkixOrDefault(cert.RawSubject, cert.Subject.String()))
	ReportSubjectDN(hostname, response.SubjectDN, subjectDNTotal)
	if showcert {
		response.Certificate = PemEncode(cert.Raw)
	}
	if options.DisplayDns {
		response.Domains = GetUniqueDomainsFromCert(response)
	}
	return response
}

func signatureAlgorithmName(cert *x509.Certificate) string {
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String()
	}

	var algorithm pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(cert.RawSignatureAlgorithm, &algorithm); err == nil && len(rest) == 0 && len(algorithm.Algorithm) > 0 {
		return algorithm.Algorithm.String()
	}
	return "unknown"
}

// SignatureAlgorithmFromCertificate returns the signature algorithm of a DER-encoded certificate.
// An empty string is returned when the certificate cannot be parsed.
func SignatureAlgorithmFromCertificate(rawCert []byte) string {
	cert, err := x509.ParseCertificate(rawCert)
	if err != nil {
		return ""
	}
	return signatureAlgorithmName(cert)
}

// IPAddressesToStrings returns the string form of the certificate IP addresses
func IPAddressesToStrings(ips []net.IP) []string {
	names := make([]string, 0, len(ips))
	for _, ip := range ips {
		names = append(names, ip.String())
	}
	return names
}

// GetUniqueDomainsFromCert returns unique domains extracted from certificate response
func GetUniqueDomainsFromCert(resp *CertificateResponse) []string {
	domains := map[string]struct{}{}
	for _, domain := range resp.SubjectAN {
		if net.ParseIP(domain) != nil {
			continue
		}
		domains[trimWildcardPrefix(domain)] = struct{}{}
	}
	if resp.SubjectCN != "" {
		domains[trimWildcardPrefix(resp.SubjectCN)] = struct{}{}
	}
	return mapsutil.GetKeys(domains)
}

func trimWildcardPrefix(hostname string) string {
	return strings.TrimPrefix(hostname, "*.")
}

// IntersectStringSlices returns intersection of two string slices
func IntersectStringSlices(s1 []string, s2 []string) []string {
	res := []string{}
	slicemap := map[string]struct{}{}
	var rangeslice []string

	// create a map of small slice and iterate over larger slice
	if len(s1) < len(s2) {
		for _, v := range s1 {
			slicemap[v] = struct{}{}
		}
		rangeslice = s2
	} else {
		for _, v := range s2 {
			slicemap[v] = struct{}{}
		}
		rangeslice = s1
	}
	for _, v := range rangeslice {
		if _, ok := slicemap[v]; ok {
			res = append(res, v)
		}
	}
	return res
}

// Dialer returns the dialer scan connections are opened with. With StartTLS
// set, every connection it returns has completed the plaintext upgrade.
func (o *Options) Dialer() starttls.ContextDialer {
	if o.StartTLS == "" {
		return o.Fastdialer
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 5
	}
	return &starttls.Dialer{
		Dialer:   o.Fastdialer,
		Protocol: starttls.Protocol(o.StartTLS),
		Timeout:  time.Duration(timeout) * time.Second,
	}
}

// GetAddress return address string from user input
func GetConn(ctx context.Context, hostname, ip, port string, inputOpts *Options) (net.Conn, error) {
	var address string
	if iputil.IsIP(ip) && (inputOpts.ScanAllIPs || len(inputOpts.IPVersion) > 0) {
		address = net.JoinHostPort(ip, port)
	} else {
		address = net.JoinHostPort(hostname, port)
	}
	//validation
	if (hostname == "" && ip == "") || port == "" {
		return nil, errkit.Newf("client requires valid address got port=%v,hostname=%v,ip=%v", port, hostname, ip)
	}
	rawConn, err := inputOpts.Dialer().Dial(ctx, "tcp", address)
	if err != nil {
		return nil, errkit.Wrap(err, "could not dial address")
	}
	if rawConn == nil {
		return nil, errkit.Newf("could not connect to %s", address)
	}
	// the options are shared by every scan worker, so the default is applied
	// to a local value instead of being written back
	timeout := inputOpts.Timeout
	if timeout == 0 {
		timeout = 5
	}
	// will set both read and write deadline
	err = rawConn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
	return rawConn, err
}

// FormatToSerialNumber converts big.Int to colon seperated hex string
// Example: 17034156255497985825694118641198758684 -> 0C:D0:A8:BE:C6:32:CF:E6:45:EC:A0:A9:B0:84:FB:1C
func FormatToSerialNumber(serialNumber *big.Int) string {
	if serialNumber == nil || serialNumber.Cmp(big.NewInt(0)) == 0 {
		return ""
	}
	b := serialNumber.Bytes()
	if len(b) == 0 {
		return ""
	}
	buf := make([]byte, 0, 3*len(b))
	x := buf[1*len(b) : 3*len(b)]
	hex.Encode(x, b)
	for i := 0; i < len(x); i += 2 {
		buf = append(buf, x[i], x[i+1], ':')
	}
	return strings.ToUpper(string(buf[:len(buf)-1]))
}

// IsClientCertRequiredError checks if the error is due to a client certificate being required by the server
func IsClientCertRequiredError(err error) bool {
	switch remoteAlert(err) {
	case "bad certificate", "certificate required":
		return true
	}
	return false
}

// IsClientCertRequired reports whether a handshake failed because the server
// requires a client certificate. certRequested tells whether the server asked
// for one. Up to TLS 1.2 a server answers a missing certificate with a
// handshake failure alert (RFC 5246, section 7.4.6), which has other causes
// too, so it only counts after such a request.
func IsClientCertRequired(err error, certRequested bool) bool {
	return IsClientCertRequiredError(err) || (certRequested && remoteAlert(err) == "handshake failure")
}

// remoteAlert returns the description of the TLS alert the server ended the
// handshake with, or an empty string for any other error.
func remoteAlert(err error) string {
	nerr := &net.OpError{}
	if errors.As(err, &nerr) && nerr.Op == "remote error" {
		return strings.TrimPrefix(nerr.Err.Error(), "tls: ")
	}
	return ""
}
