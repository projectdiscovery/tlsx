package clients

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestIssuerFetchIsSharedAcrossCertificates keeps a scan of many hosts under one
// CA from paying one issuer fetch per host. The certificate names the issuer, and
// the CRL cannot be verified without it, so the fetch has to happen; it should
// happen once for the CA rather than once for every certificate under it.
func TestIssuerFetchIsSharedAcrossCertificates(t *testing.T) {
	now := time.Now()
	_, ca, caKey := testCA(t, now)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})

	var issuerFetches, crlFetches int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.der" {
			atomic.AddInt64(&issuerFetches, 1)
			_, _ = w.Write(caPEM)
			return
		}
		atomic.AddInt64(&crlFetches, 1)
		_, _ = w.Write([]byte{})
	}))
	defer server.Close()

	first := testLeaf(t, ca, caKey, now, []string{server.URL + "/crl/first"}, nil, server.URL+"/ca.der")
	second := testLeaf(t, ca, caKey, now, []string{server.URL + "/crl/second"}, nil, server.URL+"/ca.der")

	_, _ = isRevokedByCRL(nil, first, now)
	_, _ = isRevokedByCRL(nil, second, now)

	require.Equal(t, int64(1), atomic.LoadInt64(&issuerFetches), "the issuer of one CA was fetched once for both certificates")
	require.Equal(t, int64(2), atomic.LoadInt64(&crlFetches), "each certificate still fetched its own CRL")
}

// TestIssuerCacheIsBounded keeps the cache from growing with the scan.
func TestIssuerCacheIsBounded(t *testing.T) {
	for i := 0; i < maxCachedIssuers+10; i++ {
		storeIssuer("https://example.test/ca/"+big.NewInt(int64(i)).String(), &x509.Certificate{})
	}
	issuers.mu.Lock()
	defer issuers.mu.Unlock()
	require.LessOrEqual(t, len(issuers.byURL), maxCachedIssuers, "the issuer cache stayed within its bound")
}

// A full cache still keeps a new issuer, dropping the least recently used one
// rather than refusing every CA that comes after the first 1024.
func TestIssuerCacheEvictsLeastRecentlyUsed(t *testing.T) {
	saved := issuers
	issuers = newIssuerCache()
	defer func() { issuers = saved }()

	for i := 0; i < maxCachedIssuers; i++ {
		storeIssuer(fmt.Sprintf("https://example.test/ca/%d", i), &x509.Certificate{})
	}
	newest := "https://example.test/ca/new"
	storeIssuer(newest, &x509.Certificate{})
	require.NotNil(t, cachedIssuer(newest), "a full cache still keeps a new issuer")
	require.Nil(t, cachedIssuer("https://example.test/ca/0"), "the oldest issuer was dropped for the new one")
	issuers.mu.Lock()
	defer issuers.mu.Unlock()
	require.LessOrEqual(t, len(issuers.byURL), maxCachedIssuers, "the issuer cache stayed within its bound")
}

// The entry bound alone does not bound memory: an issuer certificate response
// can be large. The retained bytes are bounded too, and an issuer larger than
// the whole budget is not kept.
func TestIssuerCacheBoundsBytes(t *testing.T) {
	saved := issuers
	issuers = newIssuerCache()
	defer func() { issuers = saved }()

	size := maxCachedIssuerBytes/2 - 1024
	cert := func() *x509.Certificate { return &x509.Certificate{Raw: make([]byte, size)} }
	storeIssuer("a", cert())
	storeIssuer("b", cert())
	require.True(t, cachedIssuer("a") != nil)
	require.True(t, cachedIssuer("b") != nil)
	storeIssuer("c", cert())
	require.True(t, cachedIssuer("a") == nil, "the least recently used issuer is dropped for the byte bound")
	require.True(t, cachedIssuer("b") != nil)
	require.True(t, cachedIssuer("c") != nil)

	issuers.mu.Lock()
	total := issuers.bytes
	issuers.mu.Unlock()
	require.LessOrEqual(t, total, maxCachedIssuerBytes, "the retained issuer bytes stayed within their bound")

	storeIssuer("big", &x509.Certificate{Raw: make([]byte, maxCachedIssuerBytes+1)})
	require.True(t, cachedIssuer("big") == nil, "an issuer larger than the cache budget is not retained")
}

// Concurrent checks under one CA share the in-flight issuer fetch instead of each
// one fetching the issuer.
func TestIssuerFetchIsSharedAcrossConcurrentCertificates(t *testing.T) {
	now := time.Now()
	_, ca, caKey := testCA(t, now)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})

	var issuerFetches atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce, releaseOnce sync.Once
	releaseNow := func() { releaseOnce.Do(func() { close(release) }) }
	secondArrived := make(chan struct{})
	var secondOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.der" {
			if issuerFetches.Add(1) == 1 {
				startedOnce.Do(func() { close(started) })
				<-release
			} else {
				secondOnce.Do(func() { close(secondArrived) })
			}
			_, _ = w.Write(caPEM)
			return
		}
		_, _ = w.Write([]byte{})
	}))
	defer server.Close()

	saved := issuers
	issuers = newIssuerCache()
	defer func() { issuers = saved }()

	var wg sync.WaitGroup
	defer func() {
		releaseNow()
		wg.Wait()
	}()

	first := testLeaf(t, ca, caKey, now, []string{server.URL + "/crl/first"}, nil, server.URL+"/ca.der")
	second := testLeaf(t, ca, caKey, now, []string{server.URL + "/crl/second"}, nil, server.URL+"/ca.der")

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = isRevokedByCRL(nil, first, now)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first issuer fetch did not start")
	}

	joined := make(chan struct{})
	var joinOnce sync.Once
	issuers.onJoin = func() { joinOnce.Do(func() { close(joined) }) }
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = isRevokedByCRL(nil, second, now)
	}()
	select {
	case <-joined:
	case <-secondArrived:
	case <-time.After(5 * time.Second):
	}
	releaseNow()
	wg.Wait()
	require.Equal(t, int64(1), issuerFetches.Load(), "the issuer of one CA was fetched once for both concurrent certificates")
}
