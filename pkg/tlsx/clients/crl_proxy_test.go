package clients

import (
	"bufio"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

// socksProxy is a minimal SOCKS5 server that records what it is asked to reach
// and answers the request that follows.
type socksProxy struct {
	listener net.Listener
	mu       sync.Mutex
	seen     []string
	accepted int
	// serveBody answers the request that follows the tunnel; a proxy without it
	// answers 404 so the fetch fails.
	serveBody func(*http.Request) (int, []byte)
}

func newSocksProxy(t *testing.T) *socksProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &socksProxy{listener: listener}
	go p.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return p
}

func (p *socksProxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.accepted++
		p.mu.Unlock()
		go p.handle(conn)
	}
}

func (p *socksProxy) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)

	// greeting: version, method count, methods
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// request: version, command, reserved, address type
	request := make([]byte, 4)
	if _, err := io.ReadFull(reader, request); err != nil {
		return
	}
	var host string
	switch request[3] {
	case 0x01:
		address := make([]byte, 4)
		if _, err := io.ReadFull(reader, address); err != nil {
			return
		}
		host = net.IP(address).String()
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(reader, length); err != nil {
			return
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, name); err != nil {
			return
		}
		host = string(name)
	default:
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(reader, port); err != nil {
		return
	}

	p.mu.Lock()
	p.seen = append(p.seen, host)
	p.mu.Unlock()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	// the request that follows the tunnel being established
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.seen = append(p.seen, req.Method+" "+req.URL.String())
	p.mu.Unlock()
	status, body := http.StatusNotFound, []byte(nil)
	if p.serveBody != nil {
		status, body = p.serveBody(req)
	}
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", status, http.StatusText(status), len(body))
	_, _ = conn.Write(body)
}

func (p *socksProxy) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{}, p.seen...)
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(name, "")
	}
}

// A certificate chooses the URLs revocation fetches, so the fetch has to leave
// the way the scan leaves: through the proxy the scan was given, not from this
// machine's own address.
func TestRevocationFetchUsesTheScanDialer(t *testing.T) {
	clearProxyEnv(t)
	socks := newSocksProxy(t)
	proxyDialer, err := proxy.SOCKS5("tcp", socks.listener.Addr().String(), nil, proxy.Direct)
	require.NoError(t, err)
	dialerOptions := fastdialer.DefaultOptions
	dialerOptions.ProxyDialer = &proxyDialer
	dialerOptions.DialerTimeout = 5 * time.Second
	dialer, err := fastdialer.NewDialer(dialerOptions)
	require.NoError(t, err)
	defer dialer.Close()

	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		CRLDistributionPoints: []string{"http://192.0.2.1/a-distribution-point.crl"},
	}
	revoked, ok := isRevokedByCRL(&Options{Revoked: true, Fastdialer: dialer}, cert, time.Now())
	require.False(t, revoked)
	require.False(t, ok, "a CRL that cannot be fetched leaves the status unknown")

	socks.mu.Lock()
	accepted := socks.accepted
	socks.mu.Unlock()
	t.Logf("proxy accepted %d connections", accepted)
	seen := socks.requests()
	require.NotEmpty(t, seen, "the fetch went through the scan's proxy")
	require.Equal(t, "192.0.2.1", seen[0], "the proxy was asked to reach the certificate's host")
	require.Contains(t, seen[len(seen)-1], "a-distribution-point.crl", "the proxy carried the certificate's URL")
}
