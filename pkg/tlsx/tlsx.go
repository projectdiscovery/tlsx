package tlsx

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"sync"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/auto"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/jarm"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/starttls"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/projectdiscovery/utils/errkit"
	errorutil "github.com/projectdiscovery/utils/errors" //nolint
	iputil "github.com/projectdiscovery/utils/ip"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// Service is a service for tlsx module
type Service struct {
	options  *clients.Options
	client   clients.Implementation
	scanMode string
}

// groupEnumerator is implemented by the clients that can restrict the key
// exchange groups they offer.
type groupEnumerator interface {
	EnumerateGroups(hostname, ip, port string, options clients.ConnectOptions) ([]string, error)
}

// ValidateQUIC refuses options that have no quic implementation, so they
// fail loudly instead of silently scanning over tcp or being ignored.
func ValidateQUIC(options *clients.Options) error {
	unsupported := ""
	switch {
	case options.CertsOnly:
		unsupported = "pre-handshake"
	case options.Ja3:
		unsupported = "ja3"
	case options.Ja3s:
		unsupported = "ja3s"
	case options.ClientHello:
		unsupported = "client-hello"
	case options.ServerHello:
		unsupported = "server-hello"
	case len(options.Ciphers) > 0:
		// quic is tls 1.3 only, where crypto/tls ignores the configured suites
		unsupported = "cipher-input"
	case options.MaxVersion != "" && options.MaxVersion != "tls13":
		unsupported = "max-version below tls13"
	case options.StartTLS != "":
		unsupported = "starttls"
	case options.Proxy != "":
		unsupported = "proxy"
	case options.Jarm:
		unsupported = "jarm"
	case options.TlsVersionsEnum:
		unsupported = "version-enum"
	case options.TlsCiphersEnum:
		unsupported = "cipher-enum"
	case options.TlsGroupsEnum:
		unsupported = "group-enum"
	}
	if unsupported != "" {
		return errkit.Newf("%v is not supported with quic", unsupported)
	}
	return nil
}

// resolveScanMode validates the configured scan mode and returns the engine
// actually used, without writing the default back into shared options.
func resolveScanMode(options *clients.Options) (string, error) {
	mode := options.ScanMode
	switch mode {
	case "", "ctls", "ztls", "openssl", "auto":
	default:
		// falling back to ctls would hide a typo behind a different tls engine
		return "", errkit.Newf("scan mode %v not supported (supported: ctls, ztls, openssl, auto)", mode)
	}
	if options.QUIC {
		switch mode {
		case "ztls", "openssl":
			return "", errkit.Newf("quic is only supported with ctls scan mode, got %v", mode)
		case "", "auto":
			// auto would fall back to engines that only speak tcp and report
			// the tcp endpoint as if it were the quic one
			mode = "ctls"
		}
	}
	if mode == "" {
		mode = "ctls"
	}
	return mode, nil
}

// newMu guards the options fields New fills in, so concurrent callers can
// share one *clients.Options.
var newMu sync.Mutex

// New creates a new tlsx service module
func New(options *clients.Options) (*Service, error) {
	newMu.Lock()
	defer newMu.Unlock()

	if options.QUIC {
		// before the scan mode, so a ztls-only option is named instead of ztls
		if err := ValidateQUIC(options); err != nil {
			return nil, err
		}
	}
	mode, err := resolveScanMode(options)
	if err != nil {
		return nil, err
	}
	// other backends don't support restricting key exchange groups, and auto
	// mode could silently fall back to an unrestricted handshake
	if len(options.TLSGroups) > 0 && mode != "ctls" {
		return nil, errkit.Newf("tls-groups is only supported with ctls scan mode, got %v", options.ScanMode)
	}
	if options.StartTLS != "" {
		protocol, err := starttls.Parse(options.StartTLS)
		if err != nil {
			return nil, err
		}
		if normalized := string(protocol); options.StartTLS != normalized {
			options.StartTLS = normalized
		}
	}
	service := &Service{
		options:  options,
		scanMode: mode,
	}
	if options.Fastdialer == nil {
		var err error
		options.Fastdialer, err = fastdialer.NewDialer(fastdialer.DefaultOptions)
		if err != nil {
			return nil, err
		}
	}

	switch mode {
	case "ztls":
		service.client, err = ztls.New(options)
	case "ctls":
		service.client, err = tls.New(options)
	case "openssl":
		service.client, err = openssl.New(options)
	case "auto":
		service.client, err = auto.New(options)
	}
	if err != nil {
		return nil, errorutil.NewWithTag("auto", "could not create tls service").Wrap(err) //nolint
	}
	if _, ok := service.client.(groupEnumerator); options.TlsGroupsEnum && !ok {
		return nil, errkit.Newf("group-enum is not supported with %v scan mode (supported: ctls, auto)", mode)
	}
	return service, nil
}

// Connect connects to the input returning a response structure
func (s *Service) Connect(host, ip, port string) (*clients.Response, error) {
	return s.ConnectWithOptions(host, ip, port, clients.ConnectOptions{})
}

// ConnectContext connects to the input like Connect. Cancelling ctx stops the
// dial, the handshake and any enumeration that are still running.
func (s *Service) ConnectContext(ctx context.Context, host, ip, port string) (*clients.Response, error) {
	return s.ConnectWithOptionsContext(ctx, host, ip, port, clients.ConnectOptions{})
}

// ConnectWithOptionsContext connects to the input like ConnectWithOptions.
// Cancelling ctx stops the dial, the handshake and any enumeration that are
// still running. It replaces any Context already set in options.
func (s *Service) ConnectWithOptionsContext(ctx context.Context, host, ip, port string, options clients.ConnectOptions) (*clients.Response, error) {
	options.Context = ctx
	return s.ConnectWithOptions(host, ip, port, options)
}

// isDeadline reports whether an attempt failed because the time it was given
// ran out, rather than by an answer that could differ on the next attempt.
//
// Only a deadline counts. A dial that times out is left to the retries: a lost
// SYN can clear on the next attempt, while a handshake that used its whole
// budget against the same server will not. The error is walked because the
// backends wrap it, and a wrapper hides the underlying net.Error from
// errors.As while keeping the deadline matchable.
func isDeadline(err error) bool {
	for e := err; e != nil; {
		if errors.Is(e, context.DeadlineExceeded) || errors.Is(e, os.ErrDeadlineExceeded) {
			return true
		}
		switch wrapped := e.(type) {
		case interface{ Unwrap() error }:
			e = wrapped.Unwrap()
		case interface{ Cause() error }:
			e = wrapped.Cause()
		default:
			return false
		}
	}
	return false
}

// Connect connects to the input with custom options. A Context set in options
// bounds the connection, as ConnectWithOptionsContext does.
func (s *Service) ConnectWithOptions(host, ip, port string, options clients.ConnectOptions) (*clients.Response, error) {
	var resp *clients.Response
	var err error

	//validation
	if (host == "" && ip == "") || port == "" {
		return nil, errorutil.NewWithTag("tlsx", "tlsx requires valid address got port=%v,hostname=%v,ip=%v", port, host, ip) //nolint
	}
	if s.options.QUIC && len(options.Ciphers) > 0 {
		// quic is tls 1.3 only, where crypto/tls ignores the configured suites
		return nil, errkit.Newf("%v is not supported with quic", "cipher-input")
	}

	if s.scanMode != "auto" {
		// auto mode uses different modes as fallback
		// hence that can be considered as retry
		attempts := s.options.Retries
		if attempts < 1 {
			attempts = 1
		}
		for i := 0; i < attempts; i++ {
			if ctxErr := options.BaseContext().Err(); ctxErr != nil {
				if err == nil {
					err = ctxErr
				}
				break
			}
			if resp, err = s.client.ConnectWithOptions(host, ip, port, options); resp != nil {
				err = nil
				break
			}
			// A handshake that ran out of time is not going to answer on the
			// next attempt with the same budget, so retrying it only multiplies
			// what a silent host costs the scan.
			if isDeadline(err) {
				break
			}
		}
	} else {
		if resp, err = s.client.ConnectWithOptions(host, ip, port, options); resp != nil {
			err = nil
		}
	}
	if resp == nil && err == nil {
		return nil, errorutil.NewWithTag("auto", "no response returned for connection") //nolint
	}
	if err != nil {
		wrappedErr := errorutil.NewWithTag("auto", "could not connect to host").Wrap(err) //nolint
		if s.options.ProbeStatus {
			return &clients.Response{Host: host, Port: port, Error: err.Error(), ProbeStatus: false, ServerName: options.SNI}, wrappedErr
		}
		return nil, wrappedErr
	}

	resp.PostQuantum = clients.ClassifyPostQuantum(resp)
	resp.StartTLS = s.options.StartTLS

	// the caller has stopped waiting, so skip the extra connections below
	if ctxErr := options.BaseContext().Err(); ctxErr != nil {
		return resp, ctxErr
	}

	if s.options.Jarm {
		portNum, _ := strconv.Atoi(port)
		dialHost, sni := s.jarmTarget(host, ip, options, resp)
		jarmhash, err := jarm.HashWithDialerAndSNIContext(options.BaseContext(), s.options.Dialer(), dialHost, portNum, sni, s.options.Timeout)
		if ctxErr := options.BaseContext().Err(); ctxErr != nil {
			return resp, ctxErr
		}
		if err != nil {
			return resp, err
		}
		resp.JarmHash = jarmhash
	}

	if enumerator, ok := s.client.(groupEnumerator); ok && s.options.TlsGroupsEnum {
		resp.GroupEnum, _ = enumerator.EnumerateGroups(host, ip, port, options)
	}

	if s.options.TlsVersionsEnum {
		options.EnumMode = clients.Version
		supportedTlsVersions := []string{resp.Version}
		enumeratedTlsVersions, _ := s.enumTlsVersions(host, ip, port, options)
		supportedTlsVersions = append(supportedTlsVersions, enumeratedTlsVersions...)
		resp.VersionEnum = sliceutil.Dedupe(supportedTlsVersions)
	}

	var supportedTlsCiphers []clients.TlsCiphers
	if s.options.TlsCiphersEnum {
		options.EnumMode = clients.Cipher
		for _, supportedTlsVersion := range resp.VersionEnum {
			options.VersionTLS = supportedTlsVersion
			enumeratedTlsCiphers, _ := s.enumTlsCiphers(host, ip, port, options)
			enumeratedTlsCiphers = sliceutil.Dedupe(enumeratedTlsCiphers)
			cipherTypes := clients.IdentifyCiphers(enumeratedTlsCiphers)
			supportedTlsCiphers = append(supportedTlsCiphers, clients.TlsCiphers{Version: supportedTlsVersion, Ciphers: cipherTypes})
		}
		resp.TlsCiphers = supportedTlsCiphers
	}
	// the enumerations above stop early on cancellation, so their results may be partial
	if ctxErr := options.BaseContext().Err(); ctxErr != nil {
		return resp, ctxErr
	}
	return resp, nil
}

// jarmTarget chooses the network host to dial and the TLS SNI value to send for
// JARM probes, matching clients.GetConn (and openssl's IP dialing) for target
// selection while falling back to ip when host is empty.
func (s *Service) jarmTarget(host, ip string, options clients.ConnectOptions, resp *clients.Response) (dialHost, sni string) {
	dialHost = host
	if dialHost == "" || (iputil.IsIP(ip) && (s.options.ScanAllIPs || len(s.options.IPVersion) > 0 || (resp != nil && resp.TLSConnection == "openssl"))) {
		dialHost = ip
	}
	switch {
	case options.SNI != "":
		sni = options.SNI
	case resp != nil && resp.ServerName != "":
		sni = resp.ServerName
	case host != "":
		sni = host
	default:
		sni = dialHost
	}
	return dialHost, sni
}

func (s *Service) enumTlsVersions(host, ip, port string, options clients.ConnectOptions) ([]string, error) {
	var enumeratedTlsVersions []string
	clientSupportedTlsVersions, err := s.client.SupportedTLSVersions()
	if err != nil {
		return nil, err
	}
	for _, tlsVersion := range clientSupportedTlsVersions {
		if options.BaseContext().Err() != nil {
			break
		}
		options.VersionTLS = tlsVersion
		if resp, err := s.client.ConnectWithOptions(host, ip, port, options); err == nil && resp != nil && resp.Version == tlsVersion {
			enumeratedTlsVersions = append(enumeratedTlsVersions, tlsVersion)
		}
	}
	sort.Strings(enumeratedTlsVersions)
	return enumeratedTlsVersions, nil
}

func (s *Service) enumTlsCiphers(host, ip, port string, options clients.ConnectOptions) ([]string, error) {
	options.EnumMode = clients.Cipher
	for _, cipher := range s.options.TLsCipherLevel {

		switch cipher {
		case "weak":
			options.CipherLevel = append(options.CipherLevel, clients.Weak)
		case "secure":
			options.CipherLevel = append(options.CipherLevel, clients.Secure)
		case "insecure":
			options.CipherLevel = append(options.CipherLevel, clients.Insecure)
		default:
			options.CipherLevel = append(options.CipherLevel, clients.All)
		}
	}
	return s.client.EnumerateCiphers(host, ip, port, options)
}
