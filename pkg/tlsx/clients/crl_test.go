package clients

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cfssl/revoke"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testCRL(url string, nextUpdate time.Time, serials ...int64) *cachedCRL {
	crl := &cachedCRL{url: url, nextUpdate: nextUpdate, revoked: map[string]struct{}{}}
	for _, serial := range serials {
		crl.revoked[big.NewInt(serial).Text(16)] = struct{}{}
	}
	return crl
}

func TestCRLCacheEvictsLeastRecentlyUsed(t *testing.T) {
	now := time.Now()
	later := now.Add(time.Hour)
	cache := newCRLCache(8)

	cache.put(testCRL("a", later, 1, 2))
	cache.put(testCRL("b", later, 3, 4))
	require.NotNil(t, cache.get("a", now), "a is now the most recently used")
	cache.put(testCRL("c", later, 5, 6))

	assert.Nil(t, cache.get("b", now), "b was the least recently used and must be dropped")
	assert.NotNil(t, cache.get("a", now))
	assert.NotNil(t, cache.get("c", now))
	assert.Equal(t, 6, cache.entries)

	cache.put(testCRL("too-big", later, 1, 2, 3, 4, 5, 6, 7, 8))
	assert.NotNil(t, cache.get("too-big", now), "a CRL larger than the limit is kept alone")
	assert.Nil(t, cache.get("a", now))
	assert.Equal(t, 9, cache.entries)

	cache.put(testCRL("too-big", later, 7))
	assert.Equal(t, 2, cache.entries, "replacing a CRL releases its old entries")

	cache.put(testCRL("a", later, 7))
	assert.Equal(t, 4, cache.entries)

	assert.Nil(t, cache.get("a", later), "a CRL past its next update is dropped")
	assert.Equal(t, 2, cache.entries)

	empty := newCRLCache(2)
	empty.put(testCRL("empty-1", later))
	empty.put(testCRL("empty-2", later))
	empty.put(testCRL("empty-3", later))
	assert.Nil(t, empty.get("empty-1", now), "CRLs without revoked serials count toward the limit")
	assert.Equal(t, 2, empty.entries)
}

func TestIsTLSRevokedKeepsBoundedCRLs(t *testing.T) {
	const leaves, perCRL = 12, 3
	const limit = 3 * (perCRL + 1)
	now := time.Now()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &key.PublicKey, key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	// Every CRL revokes serials 100 to 102.
	var entries []x509.RevocationListEntry
	for serial := int64(100); serial < 100+perCRL; serial++ {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: now.Add(-time.Hour)})
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, ca, key)
	require.NoError(t, err)

	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/ca.der":
			_, _ = w.Write(caDER)
		case strings.HasPrefix(r.URL.Path, "/crl/"):
			fetches.Add(1)
			_, _ = w.Write(crlDER)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	saved := crls
	crls = newCRLCache(limit)
	defer func() { crls = saved }()

	leaf := func(i int, serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			CRLDistributionPoints: []string{fmt.Sprintf("%s/crl/%d", server.URL, i)},
			IssuingCertificateURL: []string{server.URL + "/ca.der"},
		}
	}
	options := &Options{Revoked: true}
	for i := 0; i < leaves; i++ {
		assert.True(t, IsTLSRevoked(options, leaf(i, 101)), "leaf %d is on its CRL", i)
		assert.False(t, IsTLSRevoked(options, leaf(i, 7)), "leaf %d is not on its CRL", i)
		assert.LessOrEqual(t, crls.entries, limit)
	}
	assert.Equal(t, int32(leaves), fetches.Load(), "each CRL is fetched once while it is cached")
	assert.Equal(t, limit, crls.entries, "only the most recently used CRLs are kept")
	assert.Empty(t, revoke.CRLSet, "cfssl must not keep a copy of any CRL")

	assert.True(t, IsTLSRevoked(options, leaf(0, 102)), "an evicted CRL is fetched again")
	assert.Equal(t, int32(leaves+1), fetches.Load())
}

func TestIsTLSRevokedRejectsCRLNotSignedByIssuer(t *testing.T) {
	now := time.Now()
	newCA := func() (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		require.NoError(t, err)
		ca, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return ca, key, der
	}
	_, _, issuerDER := newCA()
	other, otherKey, _ := newCA()
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
	}, other, otherKey)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ca.der":
			_, _ = w.Write(issuerDER)
		case "/other.crl":
			_, _ = w.Write(crlDER)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cert := &x509.Certificate{
		SerialNumber: big.NewInt(5), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		CRLDistributionPoints: []string{server.URL + "/other.crl"},
		IssuingCertificateURL: []string{server.URL + "/ca.der"},
	}
	assert.False(t, IsTLSRevoked(&Options{Revoked: true}, cert))
	assert.True(t, IsTLSRevoked(&Options{Revoked: true, HardFail: true}, cert), "a CRL from another CA leaves the status unknown")
	assert.Nil(t, crls.get(server.URL+"/other.crl", now), "a rejected CRL is not cached")
}

func testCAAndCRL(t *testing.T, now time.Time, serials ...int64) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &key.PublicKey, key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	var entries []x509.RevocationListEntry
	for _, serial := range serials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: now.Add(-time.Hour)})
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, ca, key)
	require.NoError(t, err)
	return caDER, crlDER
}

func TestIsTLSRevokedSharesConcurrentFetches(t *testing.T) {
	now := time.Now()
	caDER, crlDER := testCAAndCRL(t, now, 101)

	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ca.der":
			_, _ = w.Write(caDER)
		case "/ca.crl":
			fetches.Add(1)
			time.Sleep(500 * time.Millisecond)
			_, _ = w.Write(crlDER)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	saved := crls
	crls = newCRLCache(100)
	defer func() { crls = saved }()

	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		CRLDistributionPoints: []string{server.URL + "/ca.crl"},
		IssuingCertificateURL: []string{server.URL + "/ca.der"},
	}
	const workers = 32
	start := make(chan struct{})
	results := make([]bool, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = IsTLSRevoked(&Options{Revoked: true}, cert)
		}(i)
	}
	close(start)
	wg.Wait()

	for i, got := range results {
		assert.True(t, got, "worker %d sees the revoked serial", i)
	}
	assert.Equal(t, int32(1), fetches.Load(), "concurrent misses for one CRL share a single fetch")
}

func TestHTTPGetRejectsOversizedBody(t *testing.T) {
	chunk := make([]byte, 1<<20)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for remaining := int64(maxFetchedBody + 1); remaining > 0; {
			n := int64(len(chunk))
			if n > remaining {
				n = remaining
			}
			if _, err := w.Write(chunk[:n]); err != nil {
				return
			}
			remaining -= n
		}
	}))
	defer server.Close()

	_, err := httpGet(server.URL)
	require.Error(t, err)
}

func TestIsTLSRevokedSkipsLDAPAndChecksNextDistributionPoint(t *testing.T) {
	now := time.Now()
	caDER, crlDER := testCAAndCRL(t, now, 5)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ca.der":
			_, _ = w.Write(caDER)
		case "/ca.crl":
			_, _ = w.Write(crlDER)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	saved := crls
	crls = newCRLCache(100)
	defer func() { crls = saved }()

	leaf := func(serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			CRLDistributionPoints: []string{"ldap:///CN=test-ca", server.URL + "/ca.crl"},
			IssuingCertificateURL: []string{server.URL + "/ca.der"},
		}
	}
	assert.True(t, IsTLSRevoked(&Options{Revoked: true}, leaf(5)))
	assert.True(t, IsTLSRevoked(&Options{Revoked: true, HardFail: true}, leaf(5)))
	assert.False(t, IsTLSRevoked(&Options{Revoked: true, HardFail: true}, leaf(6)))
}

type panicOnceRoundTripper struct {
	panicked atomic.Bool
	entered  chan struct{}
	release  chan struct{}
}

func (rt *panicOnceRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.panicked.CompareAndSwap(false, true) {
		close(rt.entered)
		<-rt.release
		panic("boom in CRL transport")
	}
	return nil, errors.New("unexpected retry")
}

func TestCRLCacheFetchPanicUnblocksWaiters(t *testing.T) {
	origClient := revoke.HTTPClient
	t.Cleanup(func() { revoke.HTTPClient = origClient })

	rt := &panicOnceRoundTripper{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	revoke.HTTPClient = &http.Client{Transport: rt}

	cache := newCRLCache(8)
	now := time.Now()
	const crlURL = "http://crl.example.test/panic.crl"

	leaderDone := make(chan any, 1)
	go func() {
		defer func() { leaderDone <- recover() }()
		_, _ = cache.fetch(nil, crlURL, now)
	}()
	<-rt.entered

	waiterDone := make(chan error, 1)
	go func() {
		crl, err := cache.fetch(nil, crlURL, now)
		if crl != nil && err == nil {
			waiterDone <- errors.New("expected error for panicked leader fetch")
			return
		}
		waiterDone <- err
	}()
	// Wait until waiter joins the inflight entry
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		cache.mu.Lock()
		_, exists := cache.inflight[crlURL]
		cache.mu.Unlock()
		if exists {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	close(rt.release)

	require.Equal(t, "boom in CRL transport", <-leaderDone)

	select {
	case err := <-waiterDone:
		require.Error(t, err)
		require.Contains(t, err.Error(), "panicked")
	case <-time.After(1 * time.Second):
		t.Fatal("waiter hung forever after leader CRL fetch panicked")
	}

	cache.mu.Lock()
	_, stuck := cache.inflight[crlURL]
	cache.mu.Unlock()
	require.False(t, stuck, "inflight entry left behind after panic")
}
