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
	"net/url"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/starttls"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"golang.org/x/net/proxy"
)

func Convertx509toResponse(options *Options, hostname string, cert *x509.Certificate, showcert bool) *CertificateResponse {
	domainNames := []string{cert.Subject.CommonName}
	domainNames = append(domainNames, cert.DNSNames...)
	// Subject alternative names cover both DNS names and IP addresses. A
	// certificate that is only valid for an IP address has no DNS names at
	// all, so listing DNSNames alone reports it as having no names.
	subjectAN := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	subjectAN = append(subjectAN, cert.DNSNames...)
	subjectAN = append(subjectAN, IPAddressesToStrings(cert.IPAddresses)...)
	response := &CertificateResponse{
		SubjectAN:          subjectAN,
		Emails:             cert.EmailAddresses,
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		Expired:            IsExpired(cert.NotAfter),
		SelfSigned:         IsSelfSigned(cert.AuthorityKeyId, cert.SubjectKeyId, cert.DNSNames),
		MisMatched:         IsMisMatchedCert(hostname, append(IPAddressesToStrings(cert.IPAddresses), domainNames...)),
		Revoked:            IsTLSRevoked(options, cert),
		WildCardCert:       IsWildCardCert(domainNames),
		IssuerCN:           cert.Issuer.CommonName,
		IssuerOrg:          cert.Issuer.Organization,
		SignatureAlgorithm: signatureAlgorithmName(cert),
		SubjectCN:          cert.Subject.CommonName,
		SubjectOrg:         cert.Subject.Organization,
		FingerprintHash: CertificateResponseFingerprintHash{
			MD5:    MD5Fingerprint(cert.Raw),
			SHA1:   SHA1Fingerprint(cert.Raw),
			SHA256: SHA256Fingerprint(cert.Raw),
		},
		Serial:             FormatToSerialNumber(cert.SerialNumber),
		PublicKeyAlgorithm: AlgorithmName(cert.PublicKeyAlgorithm),
		PublicKeyBits:      PublicKeyBits(cert.PublicKey),
	}
	response.IssuerDN = ParseASN1DNSequenceWithZpkixOrDefault(cert.RawIssuer, cert.Issuer.String())
	response.SubjectDN = ParseASN1DNSequenceWithZpkixOrDefault(cert.RawSubject, cert.Subject.String())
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

// FastdialerOptions builds fastdialer options from o's Timeout, Proxy, and
// Resolvers fields.
func (o *Options) FastdialerOptions() (fastdialer.Options, error) {
	dialerOpts := fastdialer.DefaultOptions
	if o.Timeout > 0 {
		dialerOpts.DialerTimeout = time.Duration(o.Timeout) * time.Second
	}
	if o.Proxy != "" {
		proxyURL, err := url.Parse(o.Proxy)
		if err != nil {
			return dialerOpts, errkit.Wrap(err, "could not parse proxy")
		}
		dialer, err := proxy.FromURL(proxyURL, &net.Dialer{
			Timeout: dialerOpts.DialerTimeout,
		})
		if err != nil {
			return dialerOpts, errkit.Wrap(err, "could not create proxy dialer")
		}
		dialerOpts.ProxyDialer = &dialer
	}
	if len(o.Resolvers) > 0 {
		dialerOpts.BaseResolvers = o.Resolvers
	}
	return dialerOpts, nil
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
	if serialNumber == nil {
		return ""
	}
	b := serialNumber.Bytes()
	if len(b) == 0 {
		// zero has no bytes; openssl prints it as 00 too
		return "00"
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
