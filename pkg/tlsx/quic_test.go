package tlsx_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/auto"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	ctls "github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

const quicCommonName = "quic.test"

// newQUICServer starts a QUIC listener on a loopback udp port that offers the
// given application protocols, and returns its host and port.
func newQUICServer(t *testing.T, protocols ...string) (string, string) {
	t.Helper()
	listener, err := listenQUIC(t, "127.0.0.1:0", newTestCertificate(t), protocols...)
	require.NoError(t, err)
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	return host, port
}

// listenQUIC serves QUIC handshakes with the given certificate on address
// until the test ends.
func listenQUIC(t *testing.T, address string, certificate tls.Certificate, protocols ...string) (*quic.Listener, error) {
	t.Helper()
	listener, err := quic.ListenAddr(address, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   protocols,
	}, nil)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			if _, err := listener.Accept(context.Background()); err != nil {
				return
			}
		}
	}()
	return listener, nil
}

// newTestCertificate returns a self-signed certificate for quicCommonName
// that names the given CRL distribution points.
func newTestCertificate(t *testing.T, crlDistributionPoints ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: quicCommonName},
		DNSNames:              []string{quicCommonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: crlDistributionPoints,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func newQUICServiceWithDialer(t *testing.T, dialer *fastdialer.Dialer, options *clients.Options) *tlsx.Service {
	t.Helper()
	options.Fastdialer = dialer
	options.QUIC = true
	service, err := tlsx.New(options)
	require.NoError(t, err)
	return service
}

func newQUICService(t *testing.T, options *clients.Options) *tlsx.Service {
	t.Helper()
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)
	options.Retries = 1
	return newQUICServiceWithDialer(t, dialer, options)
}

// newTestDNSServer answers A and AAAA questions for the given records, keyed
// by canonical name, and returns its address for fastdialer base resolvers.
func newTestDNSServer(t *testing.T, records map[string][]string) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		if len(req.Question) == 0 {
			_ = w.WriteMsg(resp)
			return
		}
		question := req.Question[0]
		for _, raw := range records[dns.CanonicalName(question.Name)] {
			record, err := dns.NewRR(question.Name + " " + raw)
			if err != nil || record.Header().Rrtype != question.Qtype {
				continue
			}
			resp.Answer = append(resp.Answer, record)
		}
		_ = w.WriteMsg(resp)
	})}
	done := make(chan struct{})
	go func() {
		_ = server.ActivateAndServe()
		close(done)
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
		<-done
	})
	return packetConn.LocalAddr().String()
}

// newQUICTestDialer returns a dialer that resolves names only through the
// given resolver, with any extra fastdialer options applied.
func newQUICTestDialer(t *testing.T, resolver string, configure ...func(*fastdialer.Options)) *fastdialer.Dialer {
	t.Helper()
	opts := fastdialer.DefaultOptions
	if resolver != "" {
		opts.BaseResolvers = []string{resolver}
		opts.HostsFile = false
		opts.ResolversFile = false
	}
	opts.MaxRetries = 1
	opts.DialerTimeout = 5 * time.Second
	for _, apply := range configure {
		apply(&opts)
	}
	dialer, err := fastdialer.NewDialer(opts)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)
	return dialer
}

func TestConnectQUIC(t *testing.T) {
	for _, mode := range []string{"", "ctls", "auto"} {
		t.Run("mode "+mode, func(t *testing.T) {
			host, port := newQUICServer(t, "h3")
			service := newQUICService(t, &clients.Options{ScanMode: mode, Timeout: 5})

			response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
			require.NoError(t, err)
			require.Equal(t, quicCommonName, response.SubjectCN)
			require.Equal(t, "tls13", response.Version)
			require.Equal(t, "h3", response.ALPN, "h3 is offered when no protocol is configured")
			require.Equal(t, "v1", response.QUICVersion)
			require.Equal(t, "127.0.0.1", response.IP)
			require.Equal(t, quicCommonName, response.ServerName)
			require.NotEmpty(t, response.Cipher)
			require.NotEmpty(t, response.KeyExchange)
		})
	}
}

// A configured ALPN replaces the default h3 offered by -quic.
func TestConnectQUICOffersConfiguredALPN(t *testing.T) {
	host, port := newQUICServer(t, "h3", "hq-interop")
	service := newQUICService(t, &clients.Options{ALPN: []string{"hq-interop"}, Timeout: 5})

	response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
	require.NoError(t, err)
	require.Equal(t, "hq-interop", response.ALPN)
}

// A tcp-only tls server must not be reported: the scan has to go over udp,
// including when the default auto mode is configured.
func TestConnectQUICFailsWithoutQUICServer(t *testing.T) {
	// the tcp side completes real handshakes, so a fallback to tcp would
	// return a response instead of timing out like the quic attempt does
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{newTestCertificate(t)},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	for _, mode := range []string{"", "auto"} {
		t.Run("mode "+mode, func(t *testing.T) {
			service := newQUICService(t, &clients.Options{ScanMode: mode, Timeout: 1})

			started := time.Now()
			response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
			require.Error(t, err)
			require.Nil(t, response)
			require.Less(t, time.Since(started), 4*time.Second, "the handshake is bound by the timeout")
		})
	}
}

// QUIC with zero retries under auto still makes one attempt, and New leaves
// the shared ScanMode field untouched.
func TestConnectQUICDefaultsToSingleAttempt(t *testing.T) {
	host, port := newQUICServer(t, "h3")
	dialer := newQUICTestDialer(t, "")
	options := &clients.Options{ScanMode: "auto", Retries: 0, Timeout: 5}
	service := newQUICServiceWithDialer(t, dialer, options)
	require.Equal(t, "auto", options.ScanMode)

	response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
	require.NoError(t, err)
	require.Equal(t, quicCommonName, response.SubjectCN)
}

// Concurrent workers share one Options value, so New must not write ScanMode.
func TestNewConcurrentSharedQUICOptions(t *testing.T) {
	dialer := newQUICTestDialer(t, "")
	options := &clients.Options{ScanMode: "auto", QUIC: true, Retries: 1, Timeout: 5, Fastdialer: dialer}

	start := make(chan struct{})
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := tlsx.New(options)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, "auto", options.ScanMode)
}

// New fills in a missing dialer itself, and concurrent callers that share one
// Options must not race on that write.
func TestNewConcurrentSharedQUICOptionsAllocatesDialer(t *testing.T) {
	options := &clients.Options{ScanMode: "auto", QUIC: true, Retries: 1, Timeout: 5}
	t.Cleanup(func() {
		if options.Fastdialer != nil {
			options.Fastdialer.Close()
		}
	})

	start := make(chan struct{})
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := tlsx.New(options)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.NotNil(t, options.Fastdialer)
}

func TestNewRejectsOptionsQUICCannotHonor(t *testing.T) {
	tests := []struct {
		name    string
		options clients.Options
		want    string
	}{
		{"ztls", clients.Options{ScanMode: "ztls"}, "ctls scan mode"},
		{"openssl", clients.Options{ScanMode: "openssl"}, "ctls scan mode"},
		{"unknown mode", clients.Options{ScanMode: "ctlz"}, "scan mode ctlz not supported"},
		{"starttls", clients.Options{StartTLS: "smtp"}, "starttls"},
		{"proxy", clients.Options{Proxy: "socks5://127.0.0.1:1080"}, "proxy"},
		{"jarm", clients.Options{Jarm: true}, "jarm"},
		{"version enum", clients.Options{TlsVersionsEnum: true}, "version-enum"},
		{"cipher enum", clients.Options{TlsCiphersEnum: true}, "cipher-enum"},
		{"group enum", clients.Options{TlsGroupsEnum: true}, "group-enum"},
		{"pre-handshake", clients.Options{CertsOnly: true}, "pre-handshake"},
		{"ja3", clients.Options{Ja3: true}, "ja3 is not supported"},
		{"ja3s", clients.Options{Ja3s: true}, "ja3s is not supported"},
		{"ja3 with ztls", clients.Options{Ja3: true, ScanMode: "ztls"}, "ja3 is not supported"},
		{"client hello", clients.Options{ClientHello: true}, "client-hello"},
		{"server hello", clients.Options{ServerHello: true}, "server-hello"},
		{"custom ciphers", clients.Options{Ciphers: []string{"TLS_AES_128_GCM_SHA256"}}, "cipher-input"},
		{"max version", clients.Options{MaxVersion: "tls12"}, "max-version below tls13"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.options.QUIC = true
			before := tc.options.ScanMode
			_, err := tlsx.New(&tc.options)
			require.ErrorContains(t, err, tc.want)
			if tc.name != "unknown mode" {
				require.ErrorContains(t, err, "quic")
			}
			require.Equal(t, before, tc.options.ScanMode, "New must not rewrite an invalid mode")
		})
	}
}

// -quic forces ctls, so options that need ctls must work from the default
// auto scan mode too.
func TestConnectQUICWithTLSGroups(t *testing.T) {
	host, port := newQUICServer(t, "h3")
	service := newQUICService(t, &clients.Options{ScanMode: "auto", TLSGroups: []string{"CurveP256"}, Timeout: 5})

	response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
	require.NoError(t, err)
	require.Equal(t, "CurveP256", response.KeyExchange)
}

// Concurrent cache hits share one *DNSData value, so resolution must not
// append into the slices it returns.
func TestConnectQUICConcurrentCachedDNS(t *testing.T) {
	_, port := newQUICServer(t, "h3")
	resolver := newTestDNSServer(t, map[string][]string{
		"cache.test.": {"A 127.0.0.1", "A 127.0.0.2", "A 127.0.0.3", "AAAA ::1"},
	})
	dialer := newQUICTestDialer(t, resolver)
	data, err := dialer.GetDNSData("cache.test")
	require.NoError(t, err)
	require.Equal(t, []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}, data.A)
	require.Equal(t, []string{"::1"}, data.AAAA)
	backing := data.A[:cap(data.A)]

	service := newQUICServiceWithDialer(t, dialer, &clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 5})
	start := make(chan struct{})
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			response, err := service.ConnectWithOptions("cache.test", "", port, clients.ConnectOptions{SNI: quicCommonName})
			if err == nil && response == nil {
				err = errors.New("nil response")
			}
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for err := range results {
		require.NoError(t, err)
	}
	require.Equal(t, []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}, data.A, "resolution must not modify the cached A records")
	require.Equal(t, []string{"::1"}, data.AAAA, "resolution must not modify the cached AAAA records")
	if len(backing) > len(data.A) {
		require.Empty(t, backing[len(data.A)], "resolution must not write past cached A records")
	}
}

// -timeout above five seconds must not be cut short by quic-go's default
// handshake idle timeout.
func TestConnectQUICHonorsTimeoutAboveDefault(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	host, port, err := net.SplitHostPort(listener.LocalAddr().String())
	require.NoError(t, err)
	service := newQUICService(t, &clients.Options{Timeout: 6})

	started := time.Now()
	response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{})
	elapsed := time.Since(started)
	require.Error(t, err)
	require.Nil(t, response)
	require.GreaterOrEqual(t, elapsed, 5500*time.Millisecond, "the handshake uses the configured timeout instead of quic-go's 5s default")
	require.Less(t, elapsed, 9*time.Second)
}

// The fastdialer allow/deny policy and OnValidateTarget hook apply to quic.
func TestConnectQUICHonorsFastdialerPolicy(t *testing.T) {
	t.Run("deny list", func(t *testing.T) {
		host, port := newQUICServer(t, "h3")
		dialer := newQUICTestDialer(t, "", func(opts *fastdialer.Options) {
			opts.Deny = []string{"127.0.0.0/8"}
		})
		service := newQUICServiceWithDialer(t, dialer, &clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 2})

		response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
		require.Error(t, err)
		require.Nil(t, response)
	})

	t.Run("allow port list", func(t *testing.T) {
		host, port := newQUICServer(t, "h3")
		portNumber, err := strconv.Atoi(port)
		require.NoError(t, err)
		allowedPort := portNumber + 1
		if allowedPort > 65535 {
			allowedPort = portNumber - 1
		}
		dialer := newQUICTestDialer(t, "", func(opts *fastdialer.Options) {
			opts.AllowPortList = []int{allowedPort}
		})
		service := newQUICServiceWithDialer(t, dialer, &clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 2})

		response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
		require.Error(t, err)
		require.Nil(t, response)
	})

	t.Run("validate hook", func(t *testing.T) {
		_, port := newQUICServer(t, "h3")
		resolver := newTestDNSServer(t, map[string][]string{
			"blocked.test.": {"A 127.0.0.1"},
		})
		var mu sync.Mutex
		var calls []string
		dialer := newQUICTestDialer(t, resolver, func(opts *fastdialer.Options) {
			opts.OnValidateTarget = func(hostname, ip, port string) error {
				mu.Lock()
				calls = append(calls, hostname+"|"+ip+"|"+port)
				mu.Unlock()
				return errors.New("blocked by hook")
			}
		})
		service := newQUICServiceWithDialer(t, dialer, &clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 2})

		response, err := service.ConnectWithOptions("blocked.test", "", port, clients.ConnectOptions{SNI: quicCommonName})
		require.Error(t, err)
		require.Nil(t, response)
		mu.Lock()
		defer mu.Unlock()
		require.Equal(t, []string{"blocked.test|127.0.0.1|" + port}, calls)
	})
}

// Every resolved address is a handshake candidate, not just the first one.
func TestConnectQUICTriesResolvedAddresses(t *testing.T) {
	serverHost, port := newQUICServer(t, "h3")
	require.Equal(t, "127.0.0.1", serverHost)
	resolver := newTestDNSServer(t, map[string][]string{
		"multi.test.": {"A 127.0.0.2", "A 127.0.0.1"},
	})
	dialer := newQUICTestDialer(t, resolver)
	data, err := dialer.GetDNSData("multi.test")
	require.NoError(t, err)
	require.Equal(t, []string{"127.0.0.2", "127.0.0.1"}, data.A)
	service := newQUICServiceWithDialer(t, dialer, &clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 5})

	started := time.Now()
	response, err := service.ConnectWithOptions("multi.test", "", port, clients.ConnectOptions{SNI: quicCommonName})
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", response.IP)
	require.Equal(t, quicCommonName, response.SubjectCN)
	require.Less(t, time.Since(started), 3*time.Second, "the working address is tried without waiting out the first one")
}

// Resolution failures return an error instead of trying the system resolver.
func TestConnectQUICReportsDNSFailure(t *testing.T) {
	resolver := newTestDNSServer(t, map[string][]string{})
	dialer := newQUICTestDialer(t, resolver)
	service := newQUICServiceWithDialer(t, dialer, &clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 2})

	response, err := service.ConnectWithOptions("missing.test", "", "443", clients.ConnectOptions{})
	require.Error(t, err)
	require.Nil(t, response)
}

// The revocation check fetches a CRL over http, so it must run once for the
// address that is reported, not once per address that completes a handshake.
func TestConnectQUICChecksRevocationOnce(t *testing.T) {
	var fetches atomic.Int32
	crlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		// long enough for the other address to finish its own handshake
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(crlServer.Close)
	certificate := newTestCertificate(t, crlServer.URL+"/test.crl")

	first, err := listenQUIC(t, "127.0.0.1:0", certificate, "h3")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(first.Addr().String())
	require.NoError(t, err)
	if _, err := listenQUIC(t, net.JoinHostPort("::1", port), certificate, "h3"); err != nil {
		t.Skipf("no second loopback address to serve on: %v", err)
	}
	resolver := newTestDNSServer(t, map[string][]string{
		"dual.test.": {"A 127.0.0.1", "AAAA ::1"},
	})
	dialer := newQUICTestDialer(t, resolver)
	service := newQUICServiceWithDialer(t, dialer, &clients.Options{ScanMode: "ctls", Retries: 1, Timeout: 5, Revoked: true})

	response, err := service.ConnectWithOptions("dual.test", "", port, clients.ConnectOptions{SNI: quicCommonName})
	require.NoError(t, err)
	require.Equal(t, quicCommonName, response.SubjectCN)
	require.EqualValues(t, 1, fetches.Load())
}

// Per-connection cipher lists are rejected on QUIC scans just like global
// -cipher-input, since QUIC is TLS 1.3 only and crypto/tls ignores CipherSuites.
func TestConnectQUICRejectsPerConnectionCiphers(t *testing.T) {
	host, port := newQUICServer(t, "h3")

	for _, mode := range []string{"", "ctls", "auto"} {
		t.Run("service mode "+mode, func(t *testing.T) {
			service := newQUICService(t, &clients.Options{ScanMode: mode, Timeout: 5})

			response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{
				SNI:     quicCommonName,
				Ciphers: []string{"TLS_AES_128_GCM_SHA256"},
			})
			require.Error(t, err)
			require.Nil(t, response)
			require.ErrorContains(t, err, "cipher-input")
			require.ErrorContains(t, err, "quic")
			require.NotContains(t, err.Error(), "could not connect to host", "the service rejects the options before calling the client")
		})
	}

	t.Run("ctls client direct", func(t *testing.T) {
		dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
		require.NoError(t, err)
		t.Cleanup(dialer.Close)

		client, err := ctls.New(&clients.Options{
			Fastdialer: dialer,
			QUIC:       true,
			Timeout:    5,
		})
		require.NoError(t, err)

		response, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{
			SNI:     quicCommonName,
			Ciphers: []string{"TLS_AES_128_GCM_SHA256"},
		})
		require.Error(t, err)
		require.Nil(t, response)
		require.ErrorContains(t, err, "cipher-input")
		require.ErrorContains(t, err, "quic")

		response, err = client.ConnectWithOptions(host, host, port, clients.ConnectOptions{
			SNI:        quicCommonName,
			EnumMode:   clients.Cipher,
			VersionTLS: "tls13",
			Ciphers:    []string{"TLS_AES_128_GCM_SHA256"},
		})
		require.Error(t, err)
		require.Nil(t, response)
		require.ErrorContains(t, err, "cipher-input")
		require.ErrorContains(t, err, "quic")
	})

	t.Run("ctls client direct global ciphers", func(t *testing.T) {
		dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
		require.NoError(t, err)
		t.Cleanup(dialer.Close)

		client, err := ctls.New(&clients.Options{
			Fastdialer: dialer,
			QUIC:       true,
			Timeout:    5,
			Ciphers:    []string{"TLS_AES_128_GCM_SHA256"},
		})
		require.NoError(t, err)

		response, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
		require.Error(t, err)
		require.Nil(t, response)
		require.ErrorContains(t, err, "cipher-input")
		require.ErrorContains(t, err, "quic")
	})

	t.Run("auto client direct", func(t *testing.T) {
		tcpListener, err := tls.Listen("tcp", net.JoinHostPort(host, port), &tls.Config{
			Certificates: []tls.Certificate{newTestCertificate(t)},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = tcpListener.Close() })
		go func() {
			for {
				conn, err := tcpListener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = conn.Close() }()
					_ = conn.(*tls.Conn).Handshake()
				}()
			}
		}()
		dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
		require.NoError(t, err)
		t.Cleanup(dialer.Close)

		for _, globalCiphers := range []bool{false, true} {
			name := "per-call ciphers"
			if globalCiphers {
				name = "global ciphers"
			}
			t.Run(name, func(t *testing.T) {
				options := &clients.Options{
					Fastdialer: dialer,
					QUIC:       true,
					Timeout:    5,
					Retries:    1,
				}
				connectOptions := clients.ConnectOptions{SNI: quicCommonName}
				if globalCiphers {
					options.Ciphers = []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}
				} else {
					connectOptions.Ciphers = []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}
				}
				client, err := auto.New(options)
				require.NoError(t, err)

				response, err := client.ConnectWithOptions(host, host, port, connectOptions)
				require.Error(t, err)
				require.Nil(t, response)
				require.ErrorContains(t, err, "cipher-input")
				require.ErrorContains(t, err, "quic")
			})
		}
	})
}
