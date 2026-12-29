package clients

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/net/proxy"
)

// testCA returns a CA that can sign leaves and OCSP responses.
func testCA(t *testing.T, now time.Time) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return der, cert, key
}

// testLeaf returns a leaf signed by ca, with the given CRL distribution points,
// OCSP responders and issuer URL.
func testLeaf(t *testing.T, ca *x509.Certificate, caKey crypto.Signer, now time.Time, distributionPoints, responders []string, issuerURLs ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "leaf.test"},
		DNSNames:              []string{"leaf.test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: distributionPoints,
		OCSPServer:            responders,
	}
	template.IssuingCertificateURL = issuerURLs
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// The responder the certificate names decides how much the scanner reads. An
// OCSP response for one certificate is a few kilobytes, so anything larger is
// not a response, and must not be buffered.
func TestIsTLSRevokedBoundsOCSPResponseSize(t *testing.T) {
	now := time.Now()
	caDER, ca, caKey := testCA(t, now)

	const responseSize = 8 << 20
	var served int64
	var stoppedReading atomic.Bool
	chunk := make([]byte, 1<<16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.der" {
			_, _ = w.Write(caDER)
			return
		}
		atomic.StoreInt64(&served, 0)
		for written := int64(0); written < responseSize; {
			n, err := w.Write(chunk)
			written += int64(n)
			atomic.StoreInt64(&served, written)
			if err != nil {
				stoppedReading.Store(true)
				return
			}
		}
	}))
	defer server.Close()

	cert := testLeaf(t, ca, caKey, now, nil, []string{server.URL + "/ocsp"}, server.URL+"/ca.der")
	require.False(t, IsTLSRevoked(&Options{Revoked: true}, cert), "an unreadable response leaves the status unknown")
	require.Eventually(t, stoppedReading.Load, 5*time.Second, 10*time.Millisecond, "the scanner stopped reading the response")
	require.Less(t, atomic.LoadInt64(&served), int64(responseSize), "the response was not read to the end")
}

// One certificate can name as many distribution points as it likes. Each one is
// a request to a host it chose, so the check spends a bounded number of them,
// and fetches the issuer once rather than once per distribution point.
func TestIsTLSRevokedBoundsFetchesPerCertificate(t *testing.T) {
	now := time.Now()
	caDER, ca, caKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
	}, ca, caKey)
	require.NoError(t, err)

	var total, issuerFetches int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&total, 1)
		if r.URL.Path == "/ca.der" {
			atomic.AddInt64(&issuerFetches, 1)
			_, _ = w.Write(caDER)
			return
		}
		_, _ = w.Write(crlDER)
	}))
	defer server.Close()

	var distributionPoints []string
	for i := 0; i < 200; i++ {
		distributionPoints = append(distributionPoints, fmt.Sprintf("%s/crl/%d", server.URL, i))
	}
	cert := testLeaf(t, ca, caKey, now, distributionPoints, nil, server.URL+"/ca.der")

	revoked, ok := isRevokedByCRL(nil, cert, now)
	require.False(t, revoked)
	require.False(t, ok, "a check that runs out of fetches leaves the status unknown")
	require.LessOrEqual(t, atomic.LoadInt64(&total), int64(maxRevocationFetches), "the certificate's fetch budget bounded the requests")
	require.Equal(t, int64(1), atomic.LoadInt64(&issuerFetches), "the issuer is fetched once, not once per distribution point")
}

// A responder that answers properly still decides the result.
func TestIsTLSRevokedReportsOCSPStatus(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		status int
		want   bool
	}{
		{name: "good", status: ocsp.Good, want: false},
		{name: "revoked", status: ocsp.Revoked, want: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			now := time.Now()
			caDER, ca, caKey := testCA(t, now)
			var responderURL string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ca.der" {
					_, _ = w.Write(caDER)
					return
				}
				response, err := ocsp.CreateResponse(ca, ca, ocsp.Response{
					Status:       testCase.status,
					SerialNumber: big.NewInt(7),
					ThisUpdate:   now.Add(-time.Minute),
					NextUpdate:   now.Add(time.Hour),
				}, caKey)
				require.NoError(t, err)
				_, _ = w.Write(response)
			}))
			defer server.Close()
			responderURL = server.URL + "/ocsp"

			cert := testLeaf(t, ca, caKey, now, nil, []string{responderURL}, server.URL+"/ca.der")
			require.Equal(t, testCase.want, IsTLSRevoked(&Options{Revoked: true}, cert))
		})
	}
}

// An OCSP request is a request the certificate chose too, so it leaves the way
// the scan leaves.
func TestOCSPFetchUsesTheScanDialer(t *testing.T) {
	clearProxyEnv(t)
	now := time.Now()
	caDER, ca, caKey := testCA(t, now)
	response, err := ocsp.CreateResponse(ca, ca, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: big.NewInt(7),
		ThisUpdate:   now.Add(-time.Minute),
		NextUpdate:   now.Add(time.Hour),
	}, caKey)
	require.NoError(t, err)

	socks := newSocksProxy(t)
	socks.serveBody = func(r *http.Request) (int, []byte) {
		if r.URL.Path == "/ca.der" {
			return http.StatusOK, caDER
		}
		return http.StatusOK, response
	}
	proxyDialer, err := proxy.SOCKS5("tcp", socks.listener.Addr().String(), nil, proxy.Direct)
	require.NoError(t, err)
	dialerOptions := fastdialer.DefaultOptions
	dialerOptions.ProxyDialer = &proxyDialer
	dialerOptions.DialerTimeout = 5 * time.Second
	dialer, err := fastdialer.NewDialer(dialerOptions)
	require.NoError(t, err)
	defer dialer.Close()

	cert := testLeaf(t, ca, caKey, now, nil, []string{"http://192.0.2.1/ocsp"}, "http://192.0.2.1/ca.der")
	require.False(t, IsTLSRevoked(&Options{Revoked: true, Fastdialer: dialer}, cert))

	seen := socks.requests()
	require.Contains(t, seen, "192.0.2.1", "the proxy was asked to reach the certificate's host")
	require.Contains(t, seen, "GET /ca.der", "the proxy carried the issuer fetch")
	var carriedResponder int
	for _, request := range seen {
		if strings.HasPrefix(request, "GET /") && request != "GET /ca.der" {
			carriedResponder++
		}
	}
	require.Equal(t, 1, carriedResponder, "the proxy carried the OCSP request")
}

// A redirect is a request the certificate caused too, so it is charged against
// the same budget rather than letting one fetch become ten.
func TestIsTLSRevokedBoundsRedirects(t *testing.T) {
	now := time.Now()
	_, ca, caKey := testCA(t, now)

	var requests int64
	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requests, 1)
		http.Redirect(w, r, serverURL+"/crl/again", http.StatusFound)
	}))
	defer server.Close()
	serverURL = server.URL

	cert := testLeaf(t, ca, caKey, now, []string{server.URL + "/crl/0"}, nil)
	revoked, ok := isRevokedByCRL(nil, cert, now)
	require.False(t, revoked)
	require.False(t, ok, "a fetch that cannot be completed leaves the status unknown")
	require.Equal(t, int64(maxRevocationRedirects), atomic.LoadInt64(&requests), "the redirect cap bounds the whole exchange, and it sits below the fetch budget here")
}

// A CRL whose signature cannot be checked because the budget refused the issuer
// is not trusted, and is not cached for the next certificate.
func TestIsTLSRevokedDoesNotTrustACRLItCannotVerify(t *testing.T) {
	now := time.Now()
	_, ca, caKey := testCA(t, now)
	_, otherCA, otherCAKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
	}, otherCA, otherCAKey)
	require.NoError(t, err)

	var crlRequests int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/crl/0" {
			atomic.AddInt64(&crlRequests, 1)
			_, _ = w.Write(crlDER)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	var issuerURLs []string
	for i := 0; i < maxRevocationFetches+1; i++ {
		issuerURLs = append(issuerURLs, fmt.Sprintf("%s/issuer/%d", server.URL, i))
	}
	cert := testLeaf(t, ca, caKey, now, []string{server.URL + "/crl/0"}, nil, issuerURLs...)
	revoked, ok := isRevokedByCRL(nil, cert, now)
	require.False(t, revoked)
	require.False(t, ok, "the budget refused the issuer, so the signature was never checked")
	require.LessOrEqual(t, atomic.LoadInt64(&crlRequests), int64(1), "no CRL was trusted or cached without its signature check")
}

// One certificate's unchecked CRL is not another certificate's verified one.
func TestIsTLSRevokedVerifiesACachedCRLForACertificateThatCan(t *testing.T) {
	now := time.Now()
	_, ca, caKey := testCA(t, now)
	_, otherCA, otherCAKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
	}, otherCA, otherCAKey)
	require.NoError(t, err)

	var crlRequests int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.der" {
			_, _ = w.Write(ca.Raw)
			return
		}
		atomic.AddInt64(&crlRequests, 1)
		_, _ = w.Write(crlDER)
	}))
	defer server.Close()

	distributionPoint := fmt.Sprintf("%s/crl/%d", server.URL, now.UnixNano())
	// the first certificate names no issuer, so its copy is cached unchecked
	unchecked := testLeaf(t, ca, caKey, now, []string{distributionPoint}, nil)
	revoked, ok := isRevokedByCRL(nil, unchecked, now)
	require.False(t, revoked)
	require.True(t, ok, "a certificate that names no issuer takes the CRL as it is")

	// the second can check the signature, and the cached copy is not signed by
	// the issuer it knows
	checking := testLeaf(t, ca, caKey, now, []string{distributionPoint}, nil, server.URL+"/ca.der")
	revoked, ok = isRevokedByCRL(nil, checking, now)
	require.False(t, revoked)
	require.False(t, ok, "the cached copy was fetched and rejected rather than reused")
	require.Equal(t, int64(2), atomic.LoadInt64(&crlRequests), "the second certificate fetched the CRL again")
}

// The cached case above is not the only way one certificate's unchecked CRL
// reaches another: a certificate that arrives while the first fetch is in
// flight waits for that fetch, and the result is shared. A certificate that can
// check the signature must not take the shared copy unchecked either.
func TestIsTLSRevokedVerifiesASharedCRLForACertificateThatCan(t *testing.T) {
	now := time.Now()
	_, ca, caKey := testCA(t, now)
	_, otherCA, otherCAKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
	}, otherCA, otherCAKey)
	require.NoError(t, err)

	var crlRequests int64
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.der" {
			_, _ = w.Write(ca.Raw)
			return
		}
		if atomic.AddInt64(&crlRequests, 1) == 1 {
			// hold the first fetch so the second certificate joins it
			once.Do(func() { close(started) })
			<-release
		}
		_, _ = w.Write(crlDER)
	}))
	defer server.Close()

	distributionPoint := fmt.Sprintf("%s/crl/%d", server.URL, now.UnixNano())
	unchecked := testLeaf(t, ca, caKey, now, []string{distributionPoint}, nil)
	checking := testLeaf(t, ca, caKey, now, []string{distributionPoint}, nil, server.URL+"/ca.der")

	type outcome struct {
		revoked, ok bool
	}
	leader := make(chan outcome, 1)
	go func() {
		revoked, ok := isRevokedByCRL(nil, unchecked, now)
		leader <- outcome{revoked, ok}
	}()

	<-started
	joined := make(chan struct{})
	var joinOnce sync.Once
	crls.onJoin = func() { joinOnce.Do(func() { close(joined) }) }
	defer func() { crls.onJoin = nil }()
	waiter := make(chan outcome, 1)
	go func() {
		revoked, ok := isRevokedByCRL(nil, checking, now)
		waiter <- outcome{revoked, ok}
	}()
	// the leader holds the fetch until the waiter is in the shared path, so the
	// test cannot pass by taking the cached copy instead
	select {
	case <-joined:
		close(release)
	case <-time.After(5 * time.Second):
		// release the handler before failing: the deferred server.Close waits
		// for it, so failing without this hangs the test instead of reporting
		close(release)
		t.Fatal("the second certificate did not join the in-flight fetch")
	}

	first := <-leader
	require.False(t, first.revoked)
	require.True(t, first.ok, "a certificate that names no issuer takes the CRL as it is")

	second := <-waiter
	require.False(t, second.revoked)
	require.False(t, second.ok, "the shared copy was not signed by the issuer this certificate knows")
	require.Equal(t, int64(2), atomic.LoadInt64(&crlRequests), "the waiter fetched the CRL again under its own check")
}

// The revocation client keeps the TLS settings of the client it replaced: an
// https server is not verified, since the CRL and OCSP signatures are what is
// checked. A CRL on an untrusted https server still decides the status.
func TestIsTLSRevokedFetchesUntrustedHTTPS(t *testing.T) {
	clearProxyEnv(t)
	now := time.Now()
	caDER, ca, caKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(7), RevocationTime: now.Add(-time.Hour)},
		},
	}, ca, caKey)
	require.NoError(t, err)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.der" {
			_, _ = w.Write(caDER)
			return
		}
		_, _ = w.Write(crlDER)
	}))
	defer server.Close()

	saved := crls
	crls = newCRLCache(100)
	defer func() { crls = saved }()

	cert := testLeaf(t, ca, caKey, now, []string{server.URL + "/ca.crl"}, nil, server.URL+"/ca.der")
	require.True(t, IsTLSRevoked(&Options{Revoked: true}, cert), "the CRL over an untrusted https server is still read")
}

// A certificate that names the wrong issuer must not decide the CRL result for
// a waiter whose own issuer verifies the same shared fetch. The waiter fetches
// once under its own issuer and gets the result that issuer can check.
func TestIsTLSRevokedSharedCRLWithAnotherIssuerIsRefetched(t *testing.T) {
	clearProxyEnv(t)
	now := time.Now()
	goodDER, goodCA, goodKey := testCA(t, now)
	wrongDER, _, _ := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(7), RevocationTime: now.Add(-time.Hour)},
		},
	}, goodCA, goodKey)
	require.NoError(t, err)

	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce, releaseOnce, crlOnce sync.Once
	releaseNow := func() { releaseOnce.Do(func() { close(release) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.der":
			_, _ = w.Write(goodDER)
		case "/wrong.der":
			_, _ = w.Write(wrongDER)
		default:
			crlOnce.Do(func() {
				startedOnce.Do(func() { close(started) })
				<-release
			})
			_, _ = w.Write(crlDER)
		}
	}))
	defer server.Close()
	defer releaseNow()

	savedCRLs := crls
	crls = newCRLCache(100)
	defer func() { crls = savedCRLs }()
	savedIssuers := issuers
	issuers = newIssuerCache()
	defer func() { issuers = savedIssuers }()

	distributionPoint := fmt.Sprintf("%s/crl/%d", server.URL, now.UnixNano())
	wrong := testLeaf(t, goodCA, goodKey, now, []string{distributionPoint}, nil, server.URL+"/wrong.der")
	right := testLeaf(t, goodCA, goodKey, now, []string{distributionPoint}, nil, server.URL+"/good.der")

	type outcome struct{ revoked, ok bool }
	leader := make(chan outcome, 1)
	go func() {
		revoked, ok := isRevokedByCRL(nil, wrong, now)
		leader <- outcome{revoked, ok}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		releaseNow()
		t.Fatal("the first CRL fetch did not start")
	}

	joined := make(chan struct{})
	var joinOnce sync.Once
	crls.onJoin = func() { joinOnce.Do(func() { close(joined) }) }
	defer func() { crls.onJoin = nil }()
	waiter := make(chan outcome, 1)
	go func() {
		revoked, ok := isRevokedByCRL(nil, right, now)
		waiter <- outcome{revoked, ok}
	}()
	select {
	case <-joined:
		releaseNow()
	case <-time.After(5 * time.Second):
		releaseNow()
		t.Fatal("the second certificate did not join the in-flight fetch")
	}

	first := <-leader
	require.False(t, first.revoked)
	require.False(t, first.ok, "the leader's issuer does not sign the CRL")
	second := <-waiter
	require.True(t, second.revoked, "the waiter verified the CRL against its own issuer")
	require.True(t, second.ok, "the waiter's check is known")
}

// A certificate that names an issuer it cannot fetch cannot check a CRL's
// signature, so the CRL cannot decide anything for it: the status stays unknown
// rather than reporting a serial found in a CRL signed by some other CA.
func TestIsTLSRevokedDoesNotUseACRLWhoseIssuerItCannotFetch(t *testing.T) {
	saved := crls
	crls = newCRLCache(100)
	defer func() { crls = saved }()

	now := time.Now()
	_, ca, caKey := testCA(t, now)
	_, otherCA, otherCAKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(7), RevocationTime: now.Add(-time.Hour)},
		},
	}, otherCA, otherCAKey)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/crl" {
			_, _ = w.Write(crlDER)
			return
		}
		// the issuer the certificate names is not served
		http.NotFound(w, r)
	}))
	defer server.Close()

	cert := testLeaf(t, ca, caKey, now, []string{server.URL + "/crl"}, nil, server.URL+"/ca.der")
	revoked, ok := isRevokedByCRL(nil, cert, now)
	require.False(t, revoked, "a CRL signed by another CA reported this certificate revoked")
	require.False(t, ok, "the signature could not be checked, so the status is unknown")
	require.Nil(t, crls.get(server.URL+"/crl", now, nil), "an unchecked CRL is not cached")
}

// The cache is keyed by distribution-point URL, and a URL can serve a CRL
// signed by any CA: a CRL checked against one issuer must not satisfy another
// certificate's check, or a CRL signed by another CA decides its status.
func TestIsTLSRevokedDoesNotReuseACRLVerifiedByAnotherIssuer(t *testing.T) {
	now := time.Now()
	_, caX, keyX := testCA(t, now)
	_, caY, keyY := testCA(t, now)
	require.NotEqual(t, caX.Raw, caY.Raw)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(7), RevocationTime: now.Add(-time.Hour)},
		},
	}, caX, keyX)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/x.der":
			_, _ = w.Write(caX.Raw)
		case "/y.der":
			_, _ = w.Write(caY.Raw)
		default:
			_, _ = w.Write(crlDER)
		}
	}))
	defer server.Close()

	distributionPoint := fmt.Sprintf("%s/crl/%d", server.URL, now.UnixNano())
	// the first certificate names the CA that signed the CRL, so its check
	// verifies the signature and caches the result against that issuer
	first := testLeaf(t, caX, keyX, now, []string{distributionPoint}, nil, server.URL+"/x.der")
	revoked, ok := isRevokedByCRL(nil, first, now)
	require.True(t, revoked, "the CRL is signed by this certificate's issuer and lists its serial")
	require.True(t, ok)

	// the second names another issuer, and the cached CRL is not its own
	second := testLeaf(t, caY, keyY, now, []string{distributionPoint}, nil, server.URL+"/y.der")
	revoked, ok = isRevokedByCRL(nil, second, now)
	require.False(t, revoked, "a CRL verified by another issuer decided this certificate's status")
	require.False(t, ok, "the signature was not checked against this certificate's issuer")
}

// The issuer is fetched through the same client as everything else, so a
// redirect on that URL is a request the certificate caused. When the redirect
// cannot be followed to a certificate, the CRL's signature cannot be checked and
// the status has to stay unknown; the unchecked CRL must not be cached either.
func TestIsTLSRevokedDoesNotUseACRLWhenTheIssuerRedirects(t *testing.T) {
	saved := crls
	crls = newCRLCache(100)
	defer func() { crls = saved }()

	now := time.Now()
	_, ca, caKey := testCA(t, now)
	_, otherCA, otherCAKey := testCA(t, now)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(7), RevocationTime: now.Add(-time.Hour)},
		},
	}, otherCA, otherCAKey)
	require.NoError(t, err)

	crlPath := fmt.Sprintf("/crl/%d", now.UnixNano())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ca.der":
			// the issuer URL redirects, and the target is not a certificate
			http.Redirect(w, r, "/missing-ca.der", http.StatusFound)
		case crlPath:
			_, _ = w.Write(crlDER)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cert := testLeaf(t, ca, caKey, now, []string{server.URL + crlPath}, nil, server.URL+"/ca.der")
	revoked, ok := isRevokedByCRL(nil, cert, now)
	require.False(t, revoked, "a CRL signed by another CA reported this certificate revoked")
	require.False(t, ok, "the issuer could not be fetched through its redirect, so the status is unknown")
	require.Nil(t, crls.get(server.URL+crlPath, now, nil), "an unchecked CRL is not cached")
}
