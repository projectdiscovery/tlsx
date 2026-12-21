package tlsx_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

const quicCommonName = "quic.test"

// newQUICServer starts a QUIC listener on a loopback udp port that offers the
// given application protocols, and returns its host and port.
func newQUICServer(t *testing.T, protocols ...string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: quicCommonName},
		DNSNames:     []string{quicCommonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   protocols,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			if _, err := listener.Accept(context.Background()); err != nil {
				return
			}
		}
	}()
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	return host, port
}

func newQUICService(t *testing.T, options *clients.Options) *tlsx.Service {
	t.Helper()
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)
	options.Fastdialer = dialer
	options.QUIC = true
	options.Retries = 1
	service, err := tlsx.New(options)
	require.NoError(t, err)
	return service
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

func TestConnectQUICOffersConfiguredALPN(t *testing.T) {
	host, port := newQUICServer(t, "hq-interop")
	service := newQUICService(t, &clients.Options{ALPN: []string{"hq-interop"}, Timeout: 5})

	response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: quicCommonName})
	require.NoError(t, err)
	require.Equal(t, "hq-interop", response.ALPN)
}

// A tcp-only tls server must not be reported: the scan has to go over udp.
func TestConnectQUICFailsWithoutQUICServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	service := newQUICService(t, &clients.Options{Timeout: 1})

	started := time.Now()
	response, err := service.ConnectWithOptions(host, host, port, clients.ConnectOptions{})
	require.Error(t, err)
	require.Nil(t, response)
	require.Less(t, time.Since(started), 4*time.Second, "the handshake is bound by the timeout")
}

func TestNewRejectsOptionsQUICCannotHonor(t *testing.T) {
	tests := []struct {
		name    string
		options clients.Options
		want    string
	}{
		{"ztls", clients.Options{ScanMode: "ztls"}, "ctls scan mode"},
		{"openssl", clients.Options{ScanMode: "openssl"}, "ctls scan mode"},
		{"starttls", clients.Options{StartTLS: "smtp"}, "starttls"},
		{"proxy", clients.Options{Proxy: "socks5://127.0.0.1:1080"}, "proxy"},
		{"jarm", clients.Options{Jarm: true}, "jarm"},
		{"version enum", clients.Options{TlsVersionsEnum: true}, "version-enum"},
		{"cipher enum", clients.Options{TlsCiphersEnum: true}, "cipher-enum"},
		{"group enum", clients.Options{TlsGroupsEnum: true}, "group-enum"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.options.QUIC = true
			_, err := tlsx.New(&tc.options)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "quic")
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
