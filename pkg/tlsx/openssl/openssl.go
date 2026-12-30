// Package openssl implements a tls grabbing implementation using openssl
package openssl

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"os"
	"sync"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/pkg/output/stats"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	errorutils "github.com/projectdiscovery/utils/errors" //nolint
	iputil "github.com/projectdiscovery/utils/ip"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// Client is a TLS grabbing client using crypto/tls
type Client struct {
	dialerMu sync.Mutex
	dialer   *fastdialer.Dialer
	options  *clients.Options
	rootCAs  *x509.CertPool
}

// New creates a new grabbing client using crypto/tls
func New(options *clients.Options) (*Client, error) {
	if !IsAvailable() {
		return nil, ErrNotAvailable
	}
	if options != nil && options.Proxy != "" {
		return nil, ErrProxyNotSupported
	}
	if options != nil && len(options.ALPN) > 0 {
		return nil, ErrALPNNotSupported
	}
	c := &Client{
		dialer:  options.Fastdialer,
		options: options,
	}
	if options.CACertificate != "" {
		caCert, err := os.ReadFile(options.CACertificate)
		if err != nil {
			return nil, errorutils.NewWithErr(err).WithTag(PkgTag).Msgf("could not read ca certificate") //nolint
		}
		rootCAs := x509.NewCertPool()
		if !rootCAs.AppendCertsFromPEM(caCert) {
			gologger.Error().Msgf("Could not append parsed ca-cert to config!")
		}
		c.rootCAs = rootCAs
	}
	return c, nil
}

func (c *Client) getDialer() (*fastdialer.Dialer, error) {
	c.dialerMu.Lock()
	defer c.dialerMu.Unlock()
	if c.dialer == nil {
		dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
		if err != nil {
			return nil, err
		}
		c.dialer = dialer
	}
	return c.dialer, nil
}

// Connect connects to a host and grabs the response data
func (c *Client) ConnectWithOptions(hostname, ip, port string, options clients.ConnectOptions) (*clients.Response, error) {
	opensslOpts, errx := c.getOpenSSLopts(hostname, ip, port, options)
	if errx != nil {
		return nil, errx.Msgf("failed to generate openssl options") //nolint
	}

	// timeout cannot be zero(If GOOS==windows it should be on average 3)
	// this timeout will be used by os.exec context
	// Clamp locally: scan workers share one *clients.Options, so writing
	// the default back would race between hosts.
	timeout := c.options.Timeout
	if timeout < 3 {
		timeout = 3
	}
	ctx, cancel := context.WithTimeout(options.BaseContext(), time.Duration(timeout)*time.Second)
	defer cancel()

	// validate dialer before using
	dialer, err := c.getDialer()
	if err != nil {
		return nil, errorutils.NewWithErr(err).WithTag(PkgTag, "fastdialer").Msgf("failed to create new fastdialer") //nolint
	}
	// There is no guarantee that dialed ip is same as ip used by openssl
	// this is only used to avoid inconsistencies
	rawConn, err := dialer.Dial(ctx, "tcp", opensslOpts.Address)
	if err != nil || rawConn == nil {
		return nil, errorutils.NewWithErr(err).WithTag(PkgTag, "fastdialer").Msgf("could not dial address:%v", opensslOpts.Address) //nolint
	}
	defer func() {
		_ = rawConn.Close()
	}()

	resolvedIP, _, err := net.SplitHostPort(rawConn.RemoteAddr().String())
	if err != nil {
		return nil, err
	}
	// Verification and chain output need the leaf and its intermediates from the same handshake.
	opensslOpts.CertChain = c.options.VerifyServerCertificate || c.options.TLSChain
	// Here _ contains handshake errors and other errors returned by openssl
	allowInvalidChainCerts := shouldAllowInvalidChainCerts(
		c.options.VerifyServerCertificate,
		c.options.TLSChain,
		opensslOpts.Trace,
	)
	resp, errx := getResponse(ctx, opensslOpts, allowInvalidChainCerts)
	if errx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, errorutils.NewWithTag(PkgTag, "timeout while waiting for openssl response").Wrap(ctxErr) //nolint
		}
		return nil, errx.Msgf("failed to response from openssl").WithTag(PkgTag) //nolint
	}
	if c.options.VerifyServerCertificate {
		if err := c.verifyServerCertificate(resp.AllCerts[0], resp.AllCerts[1:], opensslOpts.ServerName, hostname, ip); err != nil {
			return nil, err
		}
	}

	now := time.Now()
	response := &clients.Response{
		Timestamp:           &now,
		Host:                hostname,
		IP:                  resolvedIP,
		ProbeStatus:         true,
		Port:                port,
		Version:             resp.Session.getTLSVersion(),
		SupportedGroups:     resp.SupportedGroups,
		CertificateResponse: clients.Convertx509toResponse(c.options, clients.CertificateHost(hostname, options.SNI), resp.AllCerts[0], c.options.Cert),
		Cipher:              resp.Session.Cipher,
		TLSConnection:       "openssl",
		ServerName:          opensslOpts.ServerName,
		ClientCertRequired:  &resp.ClientCertRequired,
	}
	// s_client lists the server's own certificate first, while ctls and ztls
	// hand IsUntrustedCA the intermediates only (PeerCertificates[1:] and
	// zcrypto's Certificates[1:]). The predicate asks whether the chain carries
	// a self-signed CA that is not a known root, so a self-signed leaf must not
	// count: -un has to answer the same on all three backends.
	var chainCerts []*x509.Certificate
	if opensslOpts.CertChain || opensslOpts.Trace {
		chainCerts = certificatesWithoutLeaf(deduplicateCertificates(resp.AllCerts), resp.AllCerts[0])
	} else if certs := getCertChain(ctx, opensslOpts, !c.options.VerifyServerCertificate); len(certs) > 0 {
		// This list comes from a second handshake, whose leaf can differ from
		// resp.AllCerts[0] when the server rotates certificates, so drop it by
		// position instead of by comparing it with the first handshake's leaf.
		chainCerts = certs[1:]
	}
	response.Untrusted = clients.IsUntrustedCA(chainCerts)

	if c.options.TLSChain {
		responses := []*clients.CertificateResponse{}
		for _, v := range chainCerts {
			responses = append(responses, clients.Convertx509toResponse(c.options, clients.CertificateHost(hostname, options.SNI), v, c.options.Cert))
		}
		response.Chain = responses
	}
	return response, nil
}

func shouldAllowInvalidChainCerts(verifyServerCertificate, tlsChain, trace bool) bool {
	return !verifyServerCertificate && (tlsChain || trace)
}

func certificatesWithoutLeaf(certs []*x509.Certificate, leaf *x509.Certificate) []*x509.Certificate {
	if len(certs) > 0 && leaf != nil && bytes.Equal(certs[0].Raw, leaf.Raw) {
		return certs[1:]
	}
	return certs
}

// EnumerateCiphers enumerates all supported ciphers of openssl on target
func (c *Client) EnumerateCiphers(hostname, ip, port string, options clients.ConnectOptions) ([]string, error) {
	// filter ciphers based on given seclevel
	toEnumerate := clients.GetCiphersWithLevel(AllCiphersNames, options.CipherLevel...)

	enumeratedCiphers := []string{}

	// generate openssl options
	opensslOpts, err := c.getOpenSSLopts(hostname, ip, port, options)
	if err != nil {
		return nil, err.Msgf("failed to generate openssl options") //nolint
	}
	if opensslOpts.Protocol == TLSv1_3 {
		toEnumerate = getTLS13CipherSuites(toEnumerate)
	}
	opensslOpts.SkipCertParse = true
	gologger.Debug().Label(PkgTag).Msgf("Starting cipher enumeration with %v ciphers in %v", len(toEnumerate), options.VersionTLS)

	// Same floor as ConnectWithOptions; a zero timeout would expire every
	// probe context instantly.
	timeout := c.options.Timeout
	if timeout < 3 {
		timeout = 3
	}

	for _, v := range toEnumerate {
		if options.BaseContext().Err() != nil {
			break
		}
		func() {
			if opensslOpts.Protocol == TLSv1_3 {
				opensslOpts.CipherSuites = []string{v}
			} else {
				opensslOpts.Cipher = []string{v}
			}
			stats.IncrementOpensslTLSConnections()

			ctx, cancel := context.WithTimeout(options.BaseContext(), time.Duration(timeout)*time.Second)
			defer cancel()

			if resp, errx := getResponse(ctx, opensslOpts, false); errx == nil && isNegotiatedCipher(resp.Session.Cipher) {
				enumeratedCiphers = append(enumeratedCiphers, resp.Session.Cipher)
			}
		}()
	}
	return enumeratedCiphers, options.BaseContext().Err()
}

// isNegotiatedCipher reports whether s_client completed a handshake with cipher.
// "0000" (SSL-Session block) and "(NONE)" (TLS 1.3 "New," summary, which has
// no SSL-Session block) mean the handshake failed.
func isNegotiatedCipher(cipher string) bool {
	return cipher != "" && cipher != "0000" && cipher != "(NONE)"
}

// SupportedTLSVersions is meaningless here but necessary due to the interface system implemented
func (c *Client) SupportedTLSVersions() ([]string, error) {
	return SupportedTLSVersions, nil
}

// SupportedTLSVersions is meaningless here but necessary due to the interface system implemented
func (c *Client) SupportedTLSCiphers() ([]string, error) {
	return AllCiphersNames, nil
}

func (c *Client) getOpenSSLopts(hostname, ip, port string, options clients.ConnectOptions) (*Options, errorutils.Error) { //nolint
	var protocolVersion string
	switch {
	case options.VersionTLS != "":
		protocolVersion = options.VersionTLS
	case c.options.MinVersion != "":
		protocolVersion = c.options.MinVersion
	case c.options.MaxVersion != "":
		protocolVersion = c.options.MaxVersion
	default:
		protocolVersion = "tls12"
	}
	protocol, err := getProtocol(protocolVersion)
	if err != nil {
		return nil, errorutils.NewWithTag("openssl", "%s", err.Error()) //nolint
	}

	// Note: CLI options are omitted if given value is empty
	opensslOptions := &Options{
		ServerName: options.SNI,
		Trace:      protocol == TLSv1_3 && traceSupported,
		Protocol:   protocol,
		CAFile:     c.options.CACertificate,
		StartTLS:   c.options.StartTLS,
	}
	target := hostname
	if ip != "" && iputil.IsIP(ip) {
		target = ip
	}
	// validation
	if target == "" || port == "" {
		return nil, errorutils.NewWithTag("openssl", "client requires valid address got port=%v,hostname=%v,ip=%v", port, hostname, ip) //nolint
	}
	opensslOptions.Address = net.JoinHostPort(target, port)

	// In enum mode return if given options are not supported
	if options.EnumMode == clients.Version && (options.VersionTLS == "" || !stringsutil.EqualFoldAny(options.VersionTLS, SupportedTLSVersions...)) {
		// version not supported
		return nil, errorutils.NewWithTag("openssl", "tlsversion `%v` not supported in openssl", options.VersionTLS) //nolint
	}
	if options.EnumMode != clients.Cipher {
		ciphers := options.Ciphers
		if len(ciphers) == 0 {
			ciphers = c.options.Ciphers
		}
		opensslCiphers, err := toOpenSSLCiphers(ciphers...)
		if err != nil {
			return nil, errorutils.NewWithErr(err).WithTag("openssl") //nolint
		}
		if protocol == TLSv1_3 {
			if len(opensslCiphers) > 0 {
				opensslCiphers = getTLS13CipherSuites(opensslCiphers)
				if len(opensslCiphers) == 0 {
					return nil, errorutils.NewWithTag("openssl", "no TLS 1.3 cipher suites found in configured ciphers") //nolint
				}
			}
			opensslOptions.CipherSuites = opensslCiphers
		} else {
			opensslOptions.Cipher = opensslCiphers
		}
	} else {
		if !stringsutil.EqualFoldAny(options.VersionTLS, SupportedTLSVersions...) {
			return nil, errorutils.NewWithTag(PkgTag, "cipher enum with version %v not implemented", options.VersionTLS) //nolint
		}
	}
	if opensslOptions.ServerName == "" {
		// If there are multiple VHOST openssl returns errors unless hostname is specified (ex: projectdiscovery.io)
		opensslOptions.ServerName = hostname
	}
	return opensslOptions, nil
}

// getCertChain returns the certificates presented by the server in leaf-first order.
func getCertChain(ctx context.Context, opts *Options, allowInvalidChainCerts bool) []*x509.Certificate {
	responses := []*x509.Certificate{}
	chainOpts := *opts
	chainOpts.CertChain = true
	chainOpts.Trace = false
	args, _ := chainOpts.Args()
	result, er := execOpenSSL(ctx, args)
	if er != nil {
		return responses
	}
	var certs []*x509.Certificate
	var err error
	if allowInvalidChainCerts {
		certs, err = parseCertificatesWithInvalidChainCerts(result.Stdout)
	} else {
		certs, err = parseCertificates(result.Stdout)
	}
	if err != nil {
		return responses
	}
	return certs
}

func deduplicateCertificates(certs []*x509.Certificate) []*x509.Certificate {
	unique := make([]*x509.Certificate, 0, len(certs))
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		duplicate := false
		for _, seen := range unique {
			if seen.Equal(cert) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			unique = append(unique, cert)
		}
	}
	return unique
}

func (c *Client) verifyServerCertificate(leaf *x509.Certificate, chain []*x509.Certificate, serverName, hostname, ip string) error {
	if leaf == nil {
		return errorutils.NewWithTag(PkgTag, "server certificate verification failed: missing leaf certificate") //nolint
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain {
		if cert != nil && !cert.Equal(leaf) {
			intermediates.AddCert(cert)
		}
	}
	dnsName := serverName
	if dnsName == "" {
		if hostname != "" {
			dnsName = hostname
		} else {
			dnsName = ip
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         c.rootCAs,
		Intermediates: intermediates,
		DNSName:       dnsName,
	}); err != nil {
		return errorutils.NewWithErr(err).WithTag(PkgTag).Msgf("server certificate verification failed") //nolint
	}
	return nil
}
