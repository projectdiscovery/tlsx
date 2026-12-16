package clients

import (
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
	cache := newCRLCache(5)

	cache.put(testCRL("a", later, 1, 2))
	cache.put(testCRL("b", later, 3, 4))
	require.NotNil(t, cache.get("a", now), "a is now the most recently used")
	cache.put(testCRL("c", later, 5, 6))

	assert.Nil(t, cache.get("b", now), "b was the least recently used and must be dropped")
	assert.NotNil(t, cache.get("a", now))
	assert.NotNil(t, cache.get("c", now))
	assert.Equal(t, 4, cache.entries)

	cache.put(testCRL("too-big", later, 1, 2, 3, 4, 5, 6))
	assert.Nil(t, cache.get("too-big", now), "a CRL larger than the limit is not cached")
	assert.Equal(t, 4, cache.entries)

	cache.put(testCRL("a", later, 7))
	assert.Equal(t, 3, cache.entries, "replacing a CRL releases its old entries")

	assert.Nil(t, cache.get("c", later), "a CRL past its next update is dropped")
	assert.Equal(t, 1, cache.entries)
}

func TestIsTLSRevokedKeepsBoundedCRLs(t *testing.T) {
	const leaves, limit, perCRL = 12, 10, 3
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
	assert.Equal(t, limit/perCRL*perCRL, crls.entries, "only the most recently used CRLs are kept")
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
