// Package ztls implements a tls grabbing implementation using
// zmap zcrypto/tls library.
package ztls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/pkg/output/stats"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/supportedgroups"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls/ja3"
	"github.com/projectdiscovery/utils/conn/connpool"
	errorutil "github.com/projectdiscovery/utils/errors" //nolint
	iputil "github.com/projectdiscovery/utils/ip"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/rs/xid"
	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/tls"
	"github.com/zmap/zcrypto/x509"
)

func init() {
	asn1.AllowPermissiveParsing = true
}

// Client is a TLS grabbing client using crypto/tls
type Client struct {
	tlsConfig *tls.Config
	options   *clients.Options
}

// versionSSL30 is deprecated in zcrypto, but tlsx still has to probe for it.
const versionSSL30 = tls.VersionSSL30 //nolint:staticcheck

// versionStringToTLSVersion converts tls version string to version
var versionStringToTLSVersion = map[string]uint16{
	"ssl30": versionSSL30,
	"tls10": tls.VersionTLS10,
	"tls11": tls.VersionTLS11,
	"tls12": tls.VersionTLS12,
	"tls13": tls.VersionTLS13,
}

// versionToTLSVersionString converts tls version to version string
var versionToTLSVersionString = map[uint16]string{
	versionSSL30:     "ssl30",
	tls.VersionTLS10: "tls10",
	tls.VersionTLS11: "tls11",
	tls.VersionTLS12: "tls12",
	tls.VersionTLS13: "tls13",
}

// negotiatedVersion returns the version the server selected. TLS 1.3 keeps
// ServerHello.version at TLS 1.2 and reports the real version in supported_versions.
func negotiatedVersion(hello *tls.ServerHello) uint16 {
	if hello.SupportedVersions != nil && hello.SupportedVersions.SelectedVersion != 0 {
		return uint16(hello.SupportedVersions.SelectedVersion)
	}
	return uint16(hello.Version)
}

// New creates a new grabbing client using crypto/tls
func New(options *clients.Options) (*Client, error) {
	c := &Client{
		tlsConfig: &tls.Config{
			CertsOnly:          options.CertsOnly,
			MinVersion:         versionSSL30,
			MaxVersion:         tls.VersionTLS13,
			InsecureSkipVerify: !options.VerifyServerCertificate,
		},
		options: options,
	}

	if len(options.ALPN) > 0 {
		c.tlsConfig.NextProtos = append([]string(nil), options.ALPN...)
	}

	if len(options.Ciphers) > 0 {
		if customCiphers, err := toZTLSCiphers(options.Ciphers); err != nil {
			return nil, errorutil.NewWithTag("ztls", "could not get ztls ciphers").Wrap(err) //nolint
		} else {
			c.tlsConfig.CipherSuites = customCiphers
		}
	} else {
		// unless explicitly specified client should advertise all supported ciphers
		// Note: Go stdlib by default only advertises a safe/default list of ciphers
		c.tlsConfig.CipherSuites = AllCiphers
	}
	if options.CACertificate != "" {
		caCert, err := os.ReadFile(options.CACertificate)
		if err != nil {
			return nil, errorutil.NewWithTag("ztls", "could not read ca certificate").Wrap(err) //nolint
		}
		certPool := x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(caCert) {
			gologger.Error().Msgf("Could not append parsed ca-cert to config!")
		}
		c.tlsConfig.RootCAs = certPool
	}
	if options.MinVersion != "" {
		version, ok := versionStringToTLSVersion[options.MinVersion]
		if !ok {
			return nil, fmt.Errorf("invalid min version specified: %s", options.MinVersion)
		} else {
			c.tlsConfig.MinVersion = version
		}
	}
	if options.MaxVersion != "" {
		version, ok := versionStringToTLSVersion[options.MaxVersion]
		if !ok {
			return nil, fmt.Errorf("invalid max version specified: %s", options.MaxVersion)
		} else {
			c.tlsConfig.MaxVersion = version
		}
	}
	return c, nil
}

// Connect connects to a host and grabs the response data
func (c *Client) ConnectWithOptions(hostname, ip, port string, options clients.ConnectOptions) (*clients.Response, error) {
	// Get ztls config using input
	config, err := c.getConfig(hostname, ip, port, options)
	if err != nil {
		return nil, errorutil.NewWithErr(err).Msgf("failed to create ztls config") //nolint
	}

	ctx := options.BaseContext()
	if c.options.Timeout != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(c.options.Timeout)*time.Second)
		defer cancel()
	}

	// setup tcp connection
	conn, err := clients.GetConn(ctx, hostname, ip, port, c.options)
	if err != nil {
		return nil, errorutil.NewWithErr(err).Msgf("failed to setup connection").WithTag("ztls") //nolint
	}

	// get resolvedIp
	resolvedIP, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	var clientCertRequired bool

	// new tls connection
	observedConn := supportedgroups.NewRecordingConn(conn)
	keyLog := &supportedgroups.KeyLogCapture{}
	config = config.Clone()
	config.KeyLogWriter = keyLog
	certRequested := recordCertRequest(config)
	tlsConn := tls.Client(observedConn, config)
	err = c.tlsHandshakeWithTimeout(tlsConn, conn, ctx)
	if err != nil {
		if clients.IsClientCertRequired(err, *certRequested) {
			clientCertRequired = true
		} else {
			_ = tlsConn.Close()
			return nil, errorutil.NewWithTag("ztls", "could not do tls handshake").Wrap(err) //nolint
		}
	}
	defer func() {
		_ = tlsConn.Close()
	}()

	recordedHandshake := observedConn.SnapshotAndClear()
	serverHandshakeSecret := keyLog.TakeServerHandshakeSecret()
	defer clear(recordedHandshake)
	defer clear(serverHandshakeSecret)
	var serverSupportedGroups []string

	hl := tlsConn.GetHandshakeLog()
	now := time.Now()
	response := &clients.Response{
		Timestamp:     &now,
		Host:          hostname,
		IP:            resolvedIP,
		ProbeStatus:   true,
		Port:          port,
		TLSConnection: "ztls",
		ServerName:    config.ServerName,
		ALPN:          tlsConn.ConnectionState().NegotiatedProtocol,
	}
	if hl != nil {
		if hl.ServerCertificates != nil {
			response.CertificateResponse = ConvertCertificateToResponse(c.options, clients.CertificateHost(hostname, options.SNI), ParseSimpleTLSCertificate(hl.ServerCertificates.Certificate))
			if response.CertificateResponse != nil {
				response.Untrusted = clients.IsZTLSUntrustedCA(hl.ServerCertificates.Chain)
			}
			if c.options.TLSChain {
				for _, cert := range hl.ServerCertificates.Chain {
					response.Chain = append(response.Chain, ConvertCertificateToResponse(c.options, clients.CertificateHost(hostname, options.SNI), ParseSimpleTLSCertificate(cert)))
				}
			}
		}
		if hl.ServerHello != nil {
			negotiatedTLSVersion := negotiatedVersion(hl.ServerHello)
			response.Version = versionToTLSVersionString[negotiatedTLSVersion]
			response.Cipher = hl.ServerHello.CipherSuite.String()
			if negotiatedTLSVersion == tls.VersionTLS13 {
				groups, advertised := supportedgroups.FromTLS13Records(recordedHandshake, serverHandshakeSecret, uint16(hl.ServerHello.CipherSuite))
				if advertised {
					serverSupportedGroups = groups
				}
			}
		}
		response.SupportedGroups = serverSupportedGroups
		if c.options.Ja3 {
			response.Ja3Hash = ja3.GetJa3Hash(hl.ClientHello)
		}
		if c.options.Ja3s {
			response.Ja3sHash = ja3.GetJa3sHash(hl.ServerHello)
		}
		if c.options.ClientHello {
			response.ClientHello = hl.ClientHello
		}
		if c.options.ServerHello {
			response.ServerHello = hl.ServerHello
		}
	}

	if response.Version != "tls13" {
		response.ClientCertRequired = &clientCertRequired
	}

	return response, nil
}

// EnumerateCiphers enumerate target with ciphers supported by ztls
func (c *Client) EnumerateCiphers(hostname, ip, port string, options clients.ConnectOptions) ([]string, error) {
	if options.VersionTLS == "tls13" {
		return nil, errorutil.NewWithTag("ztls", "cipher enum not supported in ztls with tls1.3") //nolint
	}

	// filter ciphers based on given seclevel
	toEnumerate := clients.GetCiphersWithLevel(AllCiphersNames, options.CipherLevel...)

	enumeratedCiphers := []string{}

	// get network address
	var address string
	if iputil.IsIP(ip) && (c.options.ScanAllIPs || len(c.options.IPVersion) > 0) {
		address = net.JoinHostPort(ip, port)
	} else {
		address = net.JoinHostPort(hostname, port)
	}

	if len(toEnumerate) == 0 {
		return enumeratedCiphers, nil
	}

	// Clamp locally instead of mutating c.options: scan workers share one
	// *clients.Options, so writing defaults here would race between hosts.
	timeout := c.options.Timeout
	if timeout <= 0 {
		timeout = 5
	}
	concurrency := c.options.CipherConcurrency
	if concurrency <= 0 {
		concurrency = 1
	}

	threads := concurrency
	if len(toEnumerate) < threads {
		threads = len(toEnumerate)
	}

	// setup connection pool
	pool, err := connpool.NewOneTimePool(options.BaseContext(), address, threads)
	if err != nil {
		return enumeratedCiphers, errorutil.NewWithErr(err).Msgf("failed to setup connection pool") //nolint
	}
	pool.Dialer = c.options.Dialer()
	go func() {
		if err := pool.Run(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			gologger.Error().Msgf("tlsx: ztls: failed to run connection pool: %v", err)
		}
	}()
	defer func() {
		_ = pool.Close()
	}()

	// create ztls base config
	baseCfg, err := c.getConfig(hostname, ip, port, options)
	if err != nil {
		return enumeratedCiphers, errorutil.NewWithErr(err).Msgf("failed to setup cfg") //nolint
	}
	gologger.Debug().Label("ztls").Msgf("Starting cipher enumeration with %v ciphers in %v", len(toEnumerate), options.VersionTLS)

	// enumerate ciphers concurrently bounded by CipherConcurrency; the pool keeps
	// dialing fresh connections so each worker can acquire one independently.
	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		ciphersCh = make(chan string)
	)
	enumerate := func(v string) {
		ctx, cancel := context.WithTimeout(options.BaseContext(), time.Duration(timeout)*time.Second)
		defer cancel()

		baseConn, err := pool.Acquire(ctx)
		if err != nil || baseConn == nil {
			return
		}
		defer baseConn.Close() //nolint:errcheck

		stats.IncrementZcryptoTLSConnections()

		cfg := baseCfg.Clone()
		cfg.CipherSuites = []uint16{ztlsCiphers[v]}
		certRequested := recordCertRequest(cfg)
		tlsConn := tls.Client(baseConn, cfg)
		defer tlsConn.Close() //nolint:errcheck

		errChan := make(chan error, 1)
		go func() {
			errChan <- tlsConn.Handshake()
		}()

		select {
		case <-ctx.Done():
			_ = baseConn.Close()
			<-errChan //nolint:errcheck
		case err := <-errChan:
			// a server asking for a client certificate has already chosen the cipher
			if err == nil || clients.IsClientCertRequired(err, *certRequested) {
				hl := tlsConn.GetHandshakeLog()
				if hl != nil && hl.ServerHello != nil {
					mu.Lock()
					enumeratedCiphers = append(enumeratedCiphers, hl.ServerHello.CipherSuite.String())
					mu.Unlock()
				}
			}
		}
	}

	wg.Add(threads)
	for i := 0; i < threads; i++ {
		go func() {
			defer wg.Done()
			for v := range ciphersCh {
				enumerate(v)
			}
		}()
	}
	for _, v := range toEnumerate {
		if options.BaseContext().Err() != nil {
			break
		}
		ciphersCh <- v
	}
	close(ciphersCh)
	wg.Wait()

	sort.Strings(enumeratedCiphers)
	// a cancelled context leaves the list partial, so report why
	return enumeratedCiphers, options.BaseContext().Err()
}

// SupportedTLSVersions returns the list of ztls library supported tls versions
func (c *Client) SupportedTLSVersions() ([]string, error) {
	return SupportedTlsVersions, nil
}

// SupportedTLSCiphers returns the list of ztls library supported ciphers
func (c *Client) SupportedTLSCiphers() ([]string, error) {
	return AllCiphersNames, nil
}

// getConfig returns tlsconfig for ztls
func (c *Client) getConfig(hostname, ip, port string, options clients.ConnectOptions) (*tls.Config, error) {
	// In enum mode return if given options are not supported
	if options.EnumMode == clients.Version && (options.VersionTLS == "" || !stringsutil.EqualFoldAny(options.VersionTLS, SupportedTlsVersions...)) {
		// version not supported
		return nil, errorutil.NewWithTag("ztls", "tlsversion `%v` not supported in ztls", options.VersionTLS) //nolint
	}
	if options.EnumMode == clients.Cipher && !stringsutil.EqualFoldAny(options.VersionTLS, SupportedTlsVersions...) {
		return nil, errorutil.NewWithTag("ztls", "cipher enum with version %v not implemented", options.VersionTLS) //nolint
	}

	// Work on a copy: the per-call settings below must not leak into the
	// client's shared config, which other connections read concurrently.
	config := c.tlsConfig.Clone()
	if config.ServerName == "" {
		if options.SNI != "" {
			config.ServerName = options.SNI
		} else if iputil.IsIP(hostname) && c.options.RandomForEmptyServerName {
			// using a random sni will return the default server certificate
			config.ServerName = xid.New().String()
		} else {
			config.ServerName = hostname
		}
	}

	if options.VersionTLS != "" {
		version, ok := versionStringToTLSVersion[options.VersionTLS]
		if !ok {
			return nil, errorutil.NewWithTag("ztls", "invalid tls version specified: %s", options.VersionTLS) //nolint
		}
		config.MinVersion = version
		config.MaxVersion = version
	}

	if len(options.Ciphers) > 0 && options.EnumMode != clients.Cipher {
		customCiphers, err := toZTLSCiphers(options.Ciphers)
		if err != nil {
			return nil, errorutil.NewWithTag("ztls", "could not get tls ciphers").Wrap(err) //nolint
		}
		config.CipherSuites = customCiphers
	}
	return config, nil
}

// tlsHandshakeWithTimeout attempts tls handshake with given timeout
func (c *Client) tlsHandshakeWithTimeout(tlsConn *tls.Conn, rawConn net.Conn, ctx context.Context) error {
	// Some TLS servers accept the TCP connection but never
	// respond to the ClientHello. Without an explicit timeout
	// at the handshake level, the process can block indefinitely,
	// eventually stalling large-scale scans.
	errChan := make(chan error, 1)

	go func() {
		errChan <- tlsConn.Handshake()
	}()

	select {
	case <-ctx.Done():
		// Closing the raw connection is safer as TLS layers might hold internal locks.
		_ = rawConn.Close()
		// Synchronously drain the channel to ensure the goroutine exits before returning.
		<-errChan                                                                                 //nolint:errcheck
		return errorutil.NewWithTag("ztls", "timeout while attempting handshake").Wrap(ctx.Err()) //nolint
	case err := <-errChan:
		return err
	}
}

// recordCertRequest makes config note whether the server asks for a client
// certificate. The result may be read once the handshake has returned.
func recordCertRequest(config *tls.Config) *bool {
	requested := false
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		requested = true
		// an empty certificate sends none, as without this callback
		return &tls.Certificate{}, nil
	}
	return &requested
}
