package clients

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

// failingProxy stands for a scan's proxy that cannot be reached: it reports
// each dial, holds it until released and then fails it.
type failingProxy struct {
	dialing chan struct{}
	release chan struct{}
}

func (p *failingProxy) Dial(network, address string) (net.Conn, error) {
	return p.DialContext(context.Background(), network, address)
}

func (p *failingProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case p.dialing <- struct{}{}:
	default:
	}
	select {
	case <-p.release:
	case <-ctx.Done():
	}
	return nil, errors.New("proxy unreachable")
}

func proxiedDialer(t *testing.T, d proxy.Dialer) *fastdialer.Dialer {
	t.Helper()
	dialerOptions := fastdialer.DefaultOptions
	dialerOptions.ProxyDialer = &d
	dialerOptions.DialerTimeout = 5 * time.Second
	dialer, err := fastdialer.NewDialer(dialerOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)
	return dialer
}

// Two scans in one process fetch the same CRL through different proxies. The
// first scan's proxy failing is not the second scan's answer: the second fetches
// through its own proxy.
func TestCRLFetchOfOneScanDoesNotTakeAnotherScansDialError(t *testing.T) {
	clearProxyEnv(t)
	now := time.Now()
	_, ca, caKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(7), RevocationTime: now.Add(-time.Hour)},
		},
	}, ca, caKey)
	require.NoError(t, err)

	broken := &failingProxy{dialing: make(chan struct{}, 1), release: make(chan struct{})}
	scanA := &Options{Revoked: true, Fastdialer: proxiedDialer(t, broken)}

	working := newSocksProxy(t)
	working.serveBody = func(*http.Request) (int, []byte) { return http.StatusOK, crlDER }
	socks, err := proxy.SOCKS5("tcp", working.listener.Addr().String(), nil, proxy.Direct)
	require.NoError(t, err)
	scanB := &Options{Revoked: true, Fastdialer: proxiedDialer(t, socks)}

	distributionPoint := fmt.Sprintf("http://192.0.2.1/route-%d.crl", now.UnixNano())
	certA := &x509.Certificate{SerialNumber: big.NewInt(3), CRLDistributionPoints: []string{distributionPoint}}
	certB := &x509.Certificate{SerialNumber: big.NewInt(7), CRLDistributionPoints: []string{distributionPoint}}

	resultA := make(chan bool, 1)
	go func() { resultA <- IsTLSRevoked(scanA, certA) }()
	select {
	case <-broken.dialing:
	case <-time.After(5 * time.Second):
		close(broken.release)
		t.Fatal("scan A did not start its fetch")
	}

	resultB := make(chan bool, 1)
	go func() { resultB <- IsTLSRevoked(scanB, certB) }()
	var revokedB bool
	select {
	case revokedB = <-resultB:
		close(broken.release)
	case <-time.After(2 * time.Second):
		// scan B is waiting on scan A's fetch: let A fail and see what B gets
		close(broken.release)
		revokedB = <-resultB
	}
	require.False(t, <-resultA, "scan A's proxy is unreachable, so its status is unknown")
	require.True(t, revokedB, "scan B fetched the CRL through its own proxy and its serial is listed")
	require.NotEmpty(t, working.requests(), "scan B's fetch went through scan B's proxy")
}
