package clients

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/logrusorgru/aurora"
	zasn1 "github.com/zmap/zcrypto/encoding/asn1"
	zpkix "github.com/zmap/zcrypto/x509/pkix"

	zx509 "github.com/zmap/zcrypto/x509"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/assets"
	stringsutil "github.com/projectdiscovery/utils/strings"
	ztls "github.com/zmap/zcrypto/tls"
)

// Implementation is an interface implemented by TLSX client
type Implementation interface {
	// Connect connects to a host and grabs the response data
	ConnectWithOptions(hostname, ip, port string, options ConnectOptions) (*Response, error)

	EnumerateCiphers(hostname, ip, port string, options ConnectOptions) ([]string, error)

	// SupportedTLSVersions returns the list of supported tls versions
	SupportedTLSVersions() ([]string, error)
	// SupportedTLSCiphers returns the list of supported tls ciphers
	SupportedTLSCiphers() ([]string, error)
}

// Options contains configuration options for tlsx client
type Options struct {
	// OutputFile is the file to write output to
	OutputFile string
	// Inputs is a list of inputs to process
	Inputs goflags.StringSlice
	// InputList is the list of inputs to process
	InputList string
	// ServerName is the optional server-name for tls connection
	ServerName goflags.StringSlice
	// RandomForEmptyServerName in case of empty sni
	RandomForEmptyServerName bool
	// ReversePtrSNI performs a reverse PTR query to obtain SNI from IP
	ReversePtrSNI bool
	// Verbose enables display of verbose output
	Verbose bool
	// Version shows the version of the program
	Version bool
	// JSON enables display of JSON output
	JSON bool
	// DisplayDns enables display of unique hostname from SSL certificate response
	DisplayDns bool
	// TLSChain enables printing TLS chain information to output
	TLSChain bool
	// Deprecated: AllCiphers exists for historical compatibility and should not be used
	AllCiphers bool
	// ProbeStatus enables writing of errors with json output
	ProbeStatus bool
	// CertsOnly enables early SSL termination using ztls flag
	CertsOnly bool
	// RespOnly displays TLS respones only in CLI output
	RespOnly bool
	// Silent enables silent output display
	Silent bool
	// NoColor disables coloring of CLI output
	NoColor bool
	// Retries is the number of times to retry TLS connection
	Retries int
	// Timeout is the number of seconds to wait for connection
	Timeout int
	// Concurrency is the number of concurrent threads to process
	Concurrency int
	// Delay is the duration to wait between requests in each thread
	Delay string
	// Port is the ports to make request to
	Ports goflags.StringSlice
	// Ciphers is a list of custom ciphers to use for connection
	Ciphers goflags.StringSlice
	// TLSGroups is a list of key exchange groups to offer (ctls scan mode only)
	TLSGroups goflags.StringSlice
	// StartTLS is the plaintext protocol to upgrade before the tls handshake
	// (smtp, imap, pop3, ftp, ldap, postgres)
	StartTLS string
	// QUIC scans tls over quic (udp) instead of tcp (ctls scan mode only)
	QUIC bool
	// ALPN is the list of application protocols to offer with ALPN (ctls and ztls scan modes)
	ALPN goflags.StringSlice
	// CACertificate is the CA certificate for connection
	CACertificate string
	// MinVersion is the minimum tls version that is acceptable
	MinVersion string
	// MaxVersion is the maximum tls version that is acceptable
	MaxVersion string
	// Resolvers contains custom resolvers for the tlsx client
	Resolvers goflags.StringSlice
	// ScanMode is the tls connection mode to use: ctls, ztls, openssl or auto.
	// An empty value means ctls; any other value makes tlsx.New fail.
	ScanMode string
	// VerifyServerCertificate enables optional verification of server certificates
	VerifyServerCertificate bool
	// OpenSSL Binary Path
	OpenSSLBinary string
	// SAN displays Subject Alternative Names
	SAN bool
	// CN displays Subject Common Name
	CN bool
	// SO displays Subject Organization Name
	SO bool
	// TLSVersion displays used TLS version
	TLSVersion bool
	// PostQuantum displays the post-quantum readiness of the key exchange and certificate
	PostQuantum bool
	// NegotiatedProtocol displays the application protocol negotiated with ALPN
	NegotiatedProtocol bool
	// Cipher displays used cipher
	Cipher bool
	// Expired displays validity of TLS certificate
	Expired bool
	// SelfSigned displays if cert is self-signed
	SelfSigned bool
	// Untrusted displays if cert is untrusted
	Untrusted bool
	// MisMatched displays if the cert is mismatched
	MisMatched bool
	// Revoked enables certificate revocation checks (CRL/OCSP).
	// Off by default: enabling this downloads CRLs the certificates name, and
	// the fetches are charged against a per-certificate budget.
	Revoked bool
	// HardFail defines Revoke status when there are parse failures or other errors
	// If HardFail is true then on any error certificate is considered as revoked
	HardFail bool
	// Hash is the hash to display for certificate
	Hash string
	// Jarm calculate jarm fingerprinting with multiple probes
	Jarm bool
	// Cert displays certificate in pem format
	Cert bool
	// Ja3 displays ja3 fingerprint hash
	Ja3 bool
	// Ja3s displays ja3s fingerprint hash
	Ja3s bool
	// Scan all IP's
	ScanAllIPs bool
	// IP Version to use for scanning
	IPVersion goflags.StringSlice
	// WildcardCertCheck enables wildcard certificate check
	WildcardCertCheck bool
	// TlsVersionsEnum enumerates supported tls versions
	TlsVersionsEnum bool
	// TlsCiphersEnum enumerates supported ciphers per TLS protocol
	TlsCiphersEnum bool
	// TlsGroupsEnum enumerates supported key exchange groups
	TlsGroupsEnum bool
	// TLSCipherSecLevel
	TLsCipherLevel []string
	// ClientHello include client hello (only ztls)
	ClientHello bool
	// ServerHello include server hello (only ztls)
	ServerHello bool
	// HealthCheck performs a capabilities healthcheck
	HealthCheck bool
	// DisableUpdateCheck disables checking update
	DisableUpdateCheck bool
	// CipherConcurrency
	CipherConcurrency int

	// Fastdialer is a fastdialer dialer instance
	Fastdialer *fastdialer.Dialer
	// Serail displays certiface serial number
	Serial bool
	// Proxy is the proxy to use for tlsx
	Proxy string
	// CTLogs enables certificate transparency logs streaming mode
	CTLogs bool
	// CTLBeginning when true starts CT logs streaming from index 0
	CTLBeginning bool
	// CTLIndex allows specifying custom start index per log in the form <logURL>=<index>
	CTLIndex goflags.StringSlice
	// PDCP related options
	// Dashboard enables PDCP dashboard upload
	Dashboard bool
	// DashboardUpload specifies a file to upload to PDCP dashboard
	DashboardUpload string
	// PDCPAPIKey is the API key for PDCP authentication
	PDCPAPIKey string
	// PDCPTeamID is the team ID for PDCP uploads
	PDCPTeamID string
	// PDCPAssetID is the asset ID for PDCP uploads
	PDCPAssetID string
	// PDCPAssetName is the asset name for PDCP uploads
	PDCPAssetName string
}

// Response is the response returned for a TLS grab event
type Response struct {
	// Timestamp is the timestamp for certificate response
	Timestamp *time.Time `json:"timestamp,omitempty"`
	// Host is the host to make request to
	Host string `json:"host"`
	// IP is the IP address the request was made to
	IP string `json:"ip,omitempty"`
	// Port is the port to make request to
	Port string `json:"port"`
	// ProbeStatus is false if the tls probe failed
	ProbeStatus bool `json:"probe_status"`
	// Error is the optional error for tls request included
	// with errors_json flag.
	Error string `json:"error,omitempty"`
	// StartTLS is the plaintext protocol that was upgraded before the handshake
	StartTLS string `json:"starttls,omitempty"`
	// QUICVersion is the quic version the handshake ran in, when scanned over quic
	QUICVersion string `json:"quic_version,omitempty"`
	// Version is the tls version responded by the server
	Version string `json:"tls_version,omitempty"`
	// Cipher is the cipher for the tls request
	Cipher string `json:"cipher,omitempty"`
	// PostQuantum is the post-quantum readiness of the key exchange and the
	// leaf certificate
	PostQuantum *PostQuantum `json:"post_quantum,omitempty"`
	// ALPN is the application protocol negotiated with ALPN (e.g. h2, http/1.1),
	// empty when the server selected none or no protocols were offered
	ALPN string `json:"alpn,omitempty"`
	// KeyExchange is the negotiated key exchange group (e.g. X25519, X25519MLKEM768, CurveP256).
	// In TLS 1.3 the cipher suite name no longer encodes the key agreement
	// mechanism; this field exposes ConnectionState.CurveID so security teams
	// can audit post-quantum readiness and classical-curve usage.
	// Populated from Go 1.25+ which sets CurveID after the handshake.
	KeyExchange string `json:"key_exchange,omitempty"`
	// ConfiguredGroups is the list of key exchange groups the client was
	// restricted to with the tls-groups option.
	ConfiguredGroups []string `json:"configured_groups,omitempty"`
	// CertificateResponse is the leaf certificate embedded in json
	*CertificateResponse `json:",inline"`
	// TLSConnection is the client used for TLS connection
	// when ran using scan-mode auto.
	TLSConnection string `json:"tls_connection,omitempty"`
	// Chain is the chain of certificates
	Chain              []*CertificateResponse `json:"chain,omitempty"`
	JarmHash           string                 `json:"jarm_hash,omitempty"`
	Ja3Hash            string                 `json:"ja3_hash,omitempty"`
	Ja3sHash           string                 `json:"ja3s_hash,omitempty"`
	ServerName         string                 `json:"sni,omitempty"`
	VersionEnum        []string               `json:"version_enum,omitempty"`
	TlsCiphers         []TlsCiphers           `json:"cipher_enum,omitempty"`
	GroupEnum          []string               `json:"group_enum,omitempty"`
	ClientHello        *ztls.ClientHello      `json:"client_hello,omitempty"`
	ServerHello        *ztls.ServerHello      `json:"servers_hello,omitempty"`
	ClientCertRequired *bool                  `json:"client_cert_required,omitempty"`
	// CTLogSource is the Certificate Transparency log source for CT logs mode
	CTLogSource string `json:"ctl_source,omitempty"`
	// CTLogIndex is the index/offset of this entry in the CT log
	CTLogIndex uint64 `json:"ctl_index,omitempty"`
	// CTLogTreeSize is the total number of entries in the CT log (head)
	CTLogTreeSize uint64 `json:"ctl_tree_size,omitempty"`
	// CTLogLag is the number of pending entries (TreeSize - Index)
	CTLogLag uint64 `json:"ctl_lag,omitempty"`
}

type TlsCiphers struct {
	Version string      `json:"version,omitempty"`
	Ciphers CipherTypes `json:"ciphers,omitempty"`
}

type CipherTypes struct {
	Weak     []string `json:"weak,omitempty"`
	Insecure []string `json:"insecure,omitempty"`
	Secure   []string `json:"secure,omitempty"`
	Unknown  []string `json:"unknown,omitempty"` // cipher type not know to tlsx
}

// ColorCode returns a clone of CipherTypes with Colored Strings
func (c *CipherTypes) ColorCode(a aurora.Aurora) CipherTypes {
	ct := CipherTypes{}
	for _, v := range c.Weak {
		ct.Weak = append(ct.Weak, a.BrightYellow(v).String())
	}
	for _, v := range c.Insecure {
		ct.Insecure = append(ct.Insecure, a.BrightRed(v).String())
	}
	for _, v := range c.Secure {
		ct.Secure = append(ct.Secure, a.BrightGreen(v).String())
	}
	for _, v := range c.Unknown {
		ct.Unknown = append(ct.Unknown, a.BrightMagenta(v).String())
	}
	return ct
}

// IdentifyCiphers identifies type of ciphers from given cipherList
func IdentifyCiphers(cipherList []string) CipherTypes {
	ct := CipherTypes{}
	for _, v := range cipherList {
		switch GetCipherLevel(v) {
		case Insecure:
			ct.Insecure = append(ct.Insecure, v)
		case Secure:
			ct.Secure = append(ct.Secure, v)
		case Weak:
			ct.Weak = append(ct.Weak, v)
		default:
			ct.Unknown = append(ct.Unknown, v)
		}
	}
	return ct
}

// CertificateResponse is the response for a certificate
type CertificateResponse struct {
	// Expired specifies whether the certificate has expired
	Expired bool `json:"expired,omitempty"`
	// SelfSigned returns true if the certificate is self-signed
	SelfSigned bool `json:"self_signed,omitempty"`
	// MisMatched returns true if the certificate is mismatched
	MisMatched bool `json:"mismatched,omitempty"`
	// Revoked returns true if the certificate is revoked
	Revoked bool `json:"revoked,omitempty"`
	// Untrusted is true if the certificate is untrusted
	Untrusted bool `json:"untrusted,omitempty"`
	// NotBefore is the not-before time for certificate
	NotBefore time.Time `json:"not_before,omitempty"`
	// NotAfter is the not-after time for certificate
	NotAfter time.Time `json:"not_after,omitempty"`
	// SubjectDN is the distinguished name for cert
	SubjectDN string `json:"subject_dn,omitempty"`
	// SubjectCN is the common name for cert
	SubjectCN string `json:"subject_cn,omitempty"`
	// SubjectOrg is the organization for cert subject
	SubjectOrg []string `json:"subject_org,omitempty"`
	// SubjectAN is a list of Subject Alternative Names for the certificate
	SubjectAN []string `json:"subject_an,omitempty"`
	// Domains is list of  deduplicated subject_cn + subject_an
	Domains []string `json:"domains,omitempty"`
	//Serial is the certificate serial number
	Serial string `json:"serial,omitempty"`
	// IssuerDN is the distinguished name for cert
	IssuerDN string `json:"issuer_dn,omitempty"`
	// IssuerCN is the common name for cert
	IssuerCN string `json:"issuer_cn,omitempty"`
	// IssuerOrg is the organization for cert issuer
	IssuerOrg []string `json:"issuer_org,omitempty"`
	// Emails is a list of Emails for the certificate
	Emails []string `json:"emails,omitempty"`
	// FingerprintHash is the hashes for certificate
	FingerprintHash CertificateResponseFingerprintHash `json:"fingerprint_hash,omitempty"`
	// Certificate is the raw certificate in PEM format
	Certificate string `json:"certificate,omitempty"`
	// WildCardCert is true if tls certificate is a wildcard certificate
	WildCardCert bool `json:"wildcard_certificate,omitempty"`
	// PublicKeyAlgorithm is the algorithm of the certificate public key (e.g. RSA, ECDSA)
	PublicKeyAlgorithm string `json:"public_key_algorithm,omitempty"`
	// PublicKeyBits is the size of the certificate public key in bits
	PublicKeyBits int `json:"public_key_bits,omitempty"`
	// SignatureAlgorithm is the algorithm the issuer signed the certificate with
	// (e.g. SHA256-RSA), its OID when the parser does not know the algorithm
	SignatureAlgorithm string `json:"signature_algorithm"`
}

// CertificateDistinguishedName is a distinguished certificate name
type CertificateDistinguishedName struct {
	Country            []string `json:"country,omitempty"`
	Organization       []string `json:"organization,omitempty"`
	OrganizationalUnit []string `json:"organizational_unit,omitempty"`
	Locality           []string `json:"locality,omitempty"`
	Province           []string `json:"province,omitempty"`
	StreetAddress      []string `json:"street_address,omitempty"`
	CommonName         string   `json:"common_name,omitempty"`
}

// CertificateResponseFingerprintHash is a response for fingerprint hash of cert
type CertificateResponseFingerprintHash struct {
	// MD5 is the md5 hash for certificate
	MD5 string `json:"md5,omitempty"`
	// SHA1 is the sha1 hash for certificate
	SHA1 string `json:"sha1,omitempty"`
	// SHA256 is the sha256 hash for certificate
	SHA256 string `json:"sha256,omitempty"`
}

// MD5Fingerprint creates a fingerprint of data using the MD5 hash algorithm.
func MD5Fingerprint(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA1Fingerprint creates a fingerprint of data using the SHA1 hash algorithm.
func SHA1Fingerprint(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA256Fingerprint creates a fingerprint of data using the SHA256 hash
// algorithm.
func SHA256Fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// IsExpired returns true if the certificate has expired
func IsExpired(notAfter time.Time) bool {
	remaining := math.Round(time.Since(notAfter).Seconds())
	return remaining > 0
}

// IsSelfSigned returns true if the certificate is self-signed
//
// follows: https://security.stackexchange.com/a/162263/250973
func IsSelfSigned(authorityKeyID, subjectKeyID []byte, SANs []string) bool {
	// Traditional self-signed check: no authority key ID or authority equals subject
	if len(authorityKeyID) == 0 || bytes.Equal(authorityKeyID, subjectKeyID) {
		return true
	}

	// Additional check for poorly generated self-signed certificates:
	// Only flag as self-signed if BOTH no SANs AND no authority key ID
	// This avoids false positives with legitimate intermediate CAs
	if len(SANs) == 0 && len(authorityKeyID) == 0 {
		return true
	}

	return false
}

// CertificateHost returns the name a certificate is checked against for a
// mismatch: the server name given with -sni, which is the name the server
// chose its certificate for, or the target host when none was given.
func CertificateHost(hostname, sni string) string {
	if sni != "" {
		return sni
	}
	return hostname
}

// IsMisMatchedCert returns true if cert names(subject common name + alternative names) does not contain host
func IsMisMatchedCert(host string, alternativeNames []string) bool {
	// A fully qualified host may end with a dot ("example.com."); it names the
	// same host, so compare without it. Certificate names are taken as written,
	// as crypto/x509 does: a dNSName with a trailing dot is not a valid name.
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return true
	}
	hostIsIP := hostAsIP(host) != nil
	hostTokens := strings.Split(host, ".")
	for _, alternativeName := range alternativeNames {
		// if not wildcard, return false if name matches the host
		if !strings.Contains(alternativeName, "*") {
			if strings.EqualFold(alternativeName, host) || isSameIP(alternativeName, host) {
				return false
			}
		} else {
			// IP addresses must not match wildcard DNS names (RFC 6125 / RFC 9525)
			if hostIsIP {
				continue
			}
			// try to match the wildcard name with host
			nameTokens := strings.Split(alternativeName, ".")
			if len(hostTokens) == len(nameTokens) {
				matched := false
				for i, token := range nameTokens {
					if i == 0 {
						// match leftmost token
						matched = matchWildCardToken(token, hostTokens[i])
						if !matched {
							break
						}
					} else {
						// match all other tokens
						matched = stringsutil.EqualFoldAny(token, hostTokens[i])
						if !matched {
							break
						}
					}
				}
				// return false if all the name tokens matched the host tokens
				if matched {
					return false
				}
			}
		}
	}
	return true
}

// IsTLSRevoked returns true if the certificate has been revoked.
// Revocation checks (CRL/OCSP) only run when options.Revoked is enabled.
// When the status cannot be determined it returns options.HardFail.
func IsTLSRevoked(options *Options, cert *x509.Certificate) bool {
	if !options.Revoked || cert == nil {
		return options.HardFail
	}
	check := newRevocationCheck(options, cert, time.Now())
	revoked, ok := check.crl()
	if !ok {
		return options.HardFail
	}
	if revoked {
		return true
	}
	revoked, ok = check.ocsp()
	if !ok {
		return options.HardFail
	}
	return revoked
}

// IsZTLSRevoked returns true if the certificate has been revoked
func IsZTLSRevoked(options *Options, cert *zx509.Certificate) bool {
	xcert, err := x509.ParseCertificate(cert.Raw)
	if err != nil {
		gologger.Debug().Msgf("ztls: failed to convert zx509->x509 while checking revocation status: %v", err)
		return options.HardFail
	}
	return IsTLSRevoked(options, xcert)
}

// IsUntrustedCA returns true if the certificate is a self-signed CA
func IsUntrustedCA(certs []*x509.Certificate) bool {
	for _, c := range certs {
		if c != nil && c.IsCA && IsSelfSigned(c.AuthorityKeyId, c.SubjectKeyId, c.DNSNames) && !assets.IsRootCert(c) {
			return true
		}
	}
	return false
}

// IsZTLSUntrustedCA returns true if the certificate is a self-signed CA
func IsZTLSUntrustedCA(certs []ztls.SimpleCertificate) bool {
	for _, cert := range certs {
		parsedCert, _ := x509.ParseCertificate(cert.Raw)
		if parsedCert != nil && parsedCert.IsCA && IsSelfSigned(parsedCert.AuthorityKeyId, parsedCert.SubjectKeyId, parsedCert.DNSNames) && !assets.IsRootCert(parsedCert) {
			return true
		}
	}
	return false
}

// isSameIP returns true if both names are IP addresses and they are equal
func isSameIP(name, host string) bool {
	hostIP := hostAsIP(host)
	return hostIP != nil && hostIP.Equal(hostAsIP(name))
}

// hostAsIP parses a host that may be a raw IP, a bracketed IPv6 address, or an IPv6 address with a zone.
func hostAsIP(host string) net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	unwrapped := host
	if strings.HasPrefix(unwrapped, "[") {
		if end := strings.IndexByte(unwrapped, ']'); end > 1 {
			unwrapped = unwrapped[1:end]
		}
	}
	if zone := strings.IndexByte(unwrapped, '%'); zone >= 0 {
		unwrapped = unwrapped[:zone]
	}
	return net.ParseIP(unwrapped)
}

// matchWildCardToken matches the wildcardName token and host token
func matchWildCardToken(name, host string) bool {
	if !strings.Contains(name, "*") {
		return strings.EqualFold(name, host)
	}
	if strings.Count(name, "*") > 1 {
		return false
	}
	name, host = strings.ToLower(name), strings.ToLower(host)
	nameSubTokens := strings.Split(name, "*")
	if strings.HasPrefix(name, "*") {
		return strings.HasSuffix(host, nameSubTokens[1])
	} else if strings.HasSuffix(name, "*") {
		return strings.HasPrefix(host, nameSubTokens[0])
	}
	// the prefix and the suffix must both fit, without sharing characters
	return len(host) >= len(nameSubTokens[0])+len(nameSubTokens[1]) &&
		strings.HasPrefix(host, nameSubTokens[0]) &&
		strings.HasSuffix(host, nameSubTokens[1])
}

// IsWildCardCert returns true if the certificate is a wildcard certificate
func IsWildCardCert(names []string) bool {
	for _, name := range names {
		if strings.Contains(name, "*.") {
			return true
		}
	}
	return false
}

// PemEncode encodes a raw certificate to PEM format.
func PemEncode(cert []byte) string {
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert}); err != nil {
		return ""
	}
	return buf.String()
}

type EnumMode uint

const (
	None EnumMode = iota
	Version
	Cipher
)

type ConnectOptions struct {
	SNI         string
	VersionTLS  string
	Ciphers     []string
	CipherLevel []CipherSecLevel // Only used in cipher enum mode
	EnumMode    EnumMode         // Enumeration Mode (version or ciphers)
	// Context, when set, bounds the dial, the handshake and any enumeration
	// of the connection, so a caller can cancel them. Nil means
	// context.Background().
	Context context.Context
}

// BaseContext returns the Context of the options, or context.Background()
// when it is not set.
func (o ConnectOptions) BaseContext() context.Context {
	if o.Context != nil {
		return o.Context
	}
	return context.Background()
}

// ParseASN1DNSequenceWithZpkixOrDefault return the parsed value of ASN1DNSequence or a default string value
func ParseASN1DNSequenceWithZpkixOrDefault(data []byte, defaultValue string) string {
	if value := ParseASN1DNSequenceWithZpkix(data); value != "" {
		return value
	}
	return defaultValue
}

// ParseASN1DNSequenceWithZpkix tries to parse raw ASN1 of a TLS DN with zpkix and
// zasn1 library which includes additional information not parsed by go standard
// library which may be useful.
//
// If the parsing fails, a blank string is returned and the standard library data is used.
func ParseASN1DNSequenceWithZpkix(data []byte) string {
	var rdnSequence zpkix.RDNSequence
	var name zpkix.Name
	if _, err := zasn1.Unmarshal(data, &rdnSequence); err != nil {
		return ""
	}
	name.FillFromRDNSequence(&rdnSequence)
	dnParsedString := name.String()
	return dnParsedString
}

// revocationTimeout bounds a revocation fetch.
const revocationTimeout = 5 * time.Second

// revocationTransport returns the transport revocation fetches use. The dialer
// comes from the options of the check that caused the fetch, so a certificate's
// URLs leave the way the scan leaves, through the proxy and the resolvers it was
// given, and a library caller that set its own dialer keeps it. The rest keeps
// the settings of the retryable client the fetches used before it: the
// environment's proxy unless the scan sets both options.Proxy and
// options.Fastdialer, no connection reuse, a 4 KB bound on response headers and
// no verification of an https server, since the CRL and OCSP signatures are
// what is checked.
func revocationTransport(options *Options) *http.Transport {
	route := routeOf(options)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if route.dialer != nil {
				return route.dialer.Dial(ctx, network, address)
			}
			return (&net.Dialer{Timeout: revocationTimeout}).DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout:    revocationTimeout,
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec
		MaxResponseHeaderBytes: 4096,
		// a scan fetches from one origin per host, so there is nothing to reuse,
		// and idle connections to origins a certificate named would pile up
		DisableKeepAlives: true,
	}
	if route.environmentProxy {
		transport.Proxy = http.ProxyFromEnvironment
	}
	return transport
}

// revocationRoute is the way a scan's revocation fetches leave: its dialer and
// whether the environment's proxy applies.
type revocationRoute struct {
	dialer           *fastdialer.Dialer
	environmentProxy bool
}

func routeOf(options *Options) revocationRoute {
	if options == nil {
		return revocationRoute{environmentProxy: true}
	}
	return revocationRoute{
		dialer:           options.Fastdialer,
		environmentProxy: options.Proxy == "" || options.Fastdialer == nil,
	}
}

// revocationClientFor returns the client one check fetches with, built from the
// options the check was started with.
func revocationClientFor(options *Options) *http.Client {
	return &http.Client{
		Timeout:       revocationTimeout,
		Transport:     revocationTransport(options),
		CheckRedirect: chargeRevocationRedirect,
	}
}

// maxRevocationRedirects bounds the redirects one fetch follows, on top of the
// certificate's fetch budget, which every redirect is charged to.
const maxRevocationRedirects = 5

// revocationCheckKey carries a certificate's fetch budget through a request, so
// a redirect it follows is charged to the certificate that caused it.
type revocationCheckKey struct{}

func chargeRevocationRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= maxRevocationRedirects {
		return errors.New("too many redirects")
	}
	if check, ok := request.Context().Value(revocationCheckKey{}).(*revocationCheck); ok && check != nil {
		return check.spend()
	}
	return nil
}
