package clients

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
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
