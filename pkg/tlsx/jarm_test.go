package tlsx_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	gojarm "github.com/hdm/jarm-go"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/stretchr/testify/require"
)

func newJarmSNIServer(t *testing.T) (host, port string, getSNIs func() []string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vhost.example.test"},
		DNSNames:     []string{"vhost.example.test", "example.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert := ctls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	var (
		mu   sync.Mutex
		snis []string
	)
	cfg := &ctls.Config{
		Certificates: []ctls.Certificate{cert},
		GetConfigForClient: func(hello *ctls.ClientHelloInfo) (*ctls.Config, error) {
			mu.Lock()
			snis = append(snis, hello.ServerName)
			mu.Unlock()
			return nil, nil
		},
	}

	ln, err := ctls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)

	var (
		connsMu sync.Mutex
		conns   []net.Conn
		wg      sync.WaitGroup
	)
	acceptDone := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
		wg.Wait()
	})

	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, conn)
			connsMu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.(*ctls.Conn).Handshake()
			}(conn)
		}
	}()

	host, port, err = net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	return host, port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(snis))
		copy(out, snis)
		return out
	}
}

// TestConnectJarmTargetAndSNI verifies that JARM probes dial the resolved IP
// and carry the configured SNI instead of re-dialing host or sending host as SNI.
func TestConnectJarmTargetAndSNI(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	t.Run("scan-all-ips dials IP and sends explicit SNI", func(t *testing.T) {
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "ctls",
			ScanAllIPs: true,
			Jarm:       true,
			Retries:    1,
			Timeout:    5,
			Fastdialer: dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions("example.test", ip, port, clients.ConnectOptions{SNI: "vhost.example.test"})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)
		require.Equal(t, "vhost.example.test", resp.ServerName)

		snis := getSNIs()
		require.Len(t, snis, 11) // 1 handshake + 10 JARM probes
		for i, got := range snis {
			require.Equalf(t, "vhost.example.test", got, "client hello %d", i)
		}
	})

	t.Run("scan-all-ips dials IP and uses host as SNI", func(t *testing.T) {
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "ctls",
			ScanAllIPs: true,
			Jarm:       true,
			Retries:    1,
			Timeout:    5,
			Fastdialer: dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions("example.test", ip, port, clients.ConnectOptions{})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)

		snis := getSNIs()
		require.Len(t, snis, 11)
		for i, got := range snis {
			require.Equalf(t, "example.test", got, "client hello %d", i)
		}
	})

	t.Run("ip-version dials IP and sends explicit SNI", func(t *testing.T) {
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "ctls",
			IPVersion:  []string{"4"},
			Jarm:       true,
			Retries:    1,
			Timeout:    5,
			Fastdialer: dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions("example.test", ip, port, clients.ConnectOptions{SNI: "vhost.example.test"})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)

		snis := getSNIs()
		require.Len(t, snis, 11)
		for i, got := range snis {
			require.Equalf(t, "vhost.example.test", got, "client hello %d", i)
		}
	})

	t.Run("IP target with explicit SNI does not send IP as SNI", func(t *testing.T) {
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "ctls",
			Jarm:       true,
			Retries:    1,
			Timeout:    5,
			Fastdialer: dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions(ip, ip, port, clients.ConnectOptions{SNI: "vhost.example.test"})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)

		snis := getSNIs()
		require.Len(t, snis, 11)
		for i, got := range snis {
			require.Equalf(t, "vhost.example.test", got, "client hello %d", i)
		}
	})

	t.Run("empty host with IP target dials IP and computes JARM", func(t *testing.T) {
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "ctls",
			ScanAllIPs: true,
			Jarm:       true,
			Retries:    1,
			Timeout:    5,
			Fastdialer: dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions("", ip, port, clients.ConnectOptions{})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)

		snis := getSNIs()
		require.Len(t, snis, 11)
		require.Empty(t, snis[0], "primary handshake should send no SNI")
		for i, got := range snis[1:] {
			require.Equalf(t, ip, got, "jarm probe %d", i)
		}
	})

	t.Run("random-sni reuses handshake SNI for JARM probes", func(t *testing.T) {
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:                 "ctls",
			RandomForEmptyServerName: true,
			Jarm:                     true,
			Retries:                  1,
			Timeout:                  5,
			Fastdialer:               dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions(ip, ip, port, clients.ConnectOptions{})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.NotEmpty(t, resp.ServerName)
		require.NotEqual(t, ip, resp.ServerName)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)

		snis := getSNIs()
		require.Len(t, snis, 11)
		for i, got := range snis {
			require.Equalf(t, resp.ServerName, got, "client hello %d", i)
		}
	})

	t.Run("trailing dot FQDN strips dot for JARM SNI", func(t *testing.T) {
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "ctls",
			ScanAllIPs: true,
			Jarm:       true,
			Retries:    1,
			Timeout:    5,
			Fastdialer: dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions("example.test.", ip, port, clients.ConnectOptions{})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)

		snis := getSNIs()
		require.Len(t, snis, 11)
		for i, got := range snis {
			require.Equalf(t, "example.test", got, "client hello %d", i)
		}
	})

	t.Run("openssl mode dials explicit ip without scan-all-ips", func(t *testing.T) {
		if !openssl.IsAvailable() {
			t.Skip("openssl binary not available")
		}
		ip, port, getSNIs := newJarmSNIServer(t)
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "openssl",
			Jarm:       true,
			Retries:    1,
			Timeout:    5,
			Fastdialer: dialer,
		})
		require.NoError(t, err)

		resp, err := service.ConnectWithOptions("example.test", ip, port, clients.ConnectOptions{SNI: "vhost.example.test"})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Equal(t, "openssl", resp.TLSConnection)
		require.Len(t, resp.JarmHash, len(gojarm.ZeroHash))
		require.NotEqual(t, gojarm.ZeroHash, resp.JarmHash)

		snis := getSNIs()
		require.GreaterOrEqual(t, len(snis), 11) // openssl handshake(s) + 10 JARM probes
		for i, got := range snis[len(snis)-10:] {
			require.Equalf(t, "vhost.example.test", got, "jarm probe %d", i)
		}
	})
}
