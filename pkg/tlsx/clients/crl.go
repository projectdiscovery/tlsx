package clients

import (
	"container/list"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/cloudflare/cfssl/revoke"
)

// maxCachedCRLEntries bounds the revoked serials and per-CRL entries kept
// across all cached CRLs. cfssl keeps every fetched CRL for the life of the
// process; a long scan over many CAs would keep growing. Least recently used
// CRLs are dropped first.
const maxCachedCRLEntries = 1 << 20

// maxFetchedBody bounds the CRL and issuer certificate responses read from a
// certificate-controlled URL.
const maxFetchedBody = 64 << 20

// crlCache keeps the revoked serials of recently used CRLs, keyed by URL.
type crlCache struct {
	mu             sync.Mutex
	entries        int
	order          *list.List // front is the most recently used
	byURL          map[string]*list.Element
	inflight       map[string]*crlFetch
	limit          int
	onWaitInflight func() // test hook invoked right before blocking on an inflight fetch
}

type cachedCRL struct {
	url        string
	nextUpdate time.Time
	revoked    map[string]struct{}
}

type crlFetch struct {
	done chan struct{}
	crl  *cachedCRL
	err  error
}

func newCRLCache(limit int) *crlCache {
	return &crlCache{order: list.New(), byURL: map[string]*list.Element{}, inflight: map[string]*crlFetch{}, limit: limit}
}

var crls = newCRLCache(maxCachedCRLEntries)

// cost charges one entry for each cached CRL, so CRLs without revoked serials
// are still bounded.
func crlCost(crl *cachedCRL) int {
	return 1 + len(crl.revoked)
}

// get returns the cached CRL for url, unless it is missing or past its next update.
func (c *crlCache) get(url string, now time.Time) *cachedCRL {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(url, now)
}

func (c *crlCache) getLocked(url string, now time.Time) *cachedCRL {
	element, ok := c.byURL[url]
	if !ok {
		return nil
	}
	crl := element.Value.(*cachedCRL)
	if !now.Before(crl.nextUpdate) {
		c.remove(element)
		return nil
	}
	c.order.MoveToFront(element)
	return crl
}

func (c *crlCache) put(crl *cachedCRL) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.byURL[crl.url]; ok {
		c.remove(element)
	}
	c.byURL[crl.url] = c.order.PushFront(crl)
	c.entries += crlCost(crl)
	for c.entries > c.limit && c.order.Len() > 1 {
		c.remove(c.order.Back())
	}
}

func (c *crlCache) remove(element *list.Element) {
	crl := c.order.Remove(element).(*cachedCRL)
	delete(c.byURL, crl.url)
	c.entries -= crlCost(crl)
}

// fetch loads a CRL after a cache miss. Concurrent misses for the same URL
// share one download and parse.
func (c *crlCache) fetch(cert *x509.Certificate, url string, now time.Time) (*cachedCRL, error) {
	c.mu.Lock()
	if crl := c.getLocked(url, now); crl != nil {
		c.mu.Unlock()
		return crl, nil
	}
	if call, ok := c.inflight[url]; ok {
		onWait := c.onWaitInflight
		c.mu.Unlock()
		if onWait != nil {
			onWait()
		}
		<-call.done
		return call.crl, call.err
	}
	call := &crlFetch{done: make(chan struct{})}
	c.inflight[url] = call
	c.mu.Unlock()

	var (
		crl *cachedCRL
		err error
	)
	defer func() {
		rec := recover()
		if rec != nil {
			crl = nil
			err = fmt.Errorf("CRL fetch panicked: %v", rec)
		}
		c.mu.Lock()
		delete(c.inflight, url)
		call.crl, call.err = crl, err
		close(call.done)
		c.mu.Unlock()
		if rec != nil {
			panic(rec)
		}
	}()

	crl, err = fetchCRL(cert, url)
	if err == nil && now.Before(crl.nextUpdate) {
		c.put(crl)
	}
	return crl, err
}

// isRevokedByCRL checks cert against each of its CRL distribution points, the
// way cfssl does: LDAP URLs are skipped, and a CRL that cannot be fetched or
// whose signature does not verify against the issuer leaves the status unknown.
func isRevokedByCRL(cert *x509.Certificate, now time.Time) (revoked, ok bool) {
	serial := cert.SerialNumber.Text(16)
	for _, distributionPoint := range cert.CRLDistributionPoints {
		if u, err := url.Parse(distributionPoint); err == nil && u.Scheme == "ldap" {
			continue
		}
		crl := crls.get(distributionPoint, now)
		if crl == nil {
			var err error
			if crl, err = crls.fetch(cert, distributionPoint, now); err != nil {
				return false, false
			}
		}
		if _, found := crl.revoked[serial]; found {
			return true, true
		}
	}
	return false, true
}

func fetchCRL(cert *x509.Certificate, distributionPoint string) (*cachedCRL, error) {
	body, err := httpGet(distributionPoint)
	if err != nil {
		return nil, err
	}
	// The same parser and signature check as cfssl. x509.ParseRevocationList
	// allocates about three times as much for each CRL, which concurrent
	// workers pay at once. ParseCRL also accepts PEM.
	certList, err := x509.ParseCRL(body) //nolint:staticcheck
	if err != nil {
		return nil, err
	}
	if issuer := fetchIssuer(cert); issuer != nil {
		if err := issuer.CheckCRLSignature(certList); err != nil { //nolint:staticcheck
			return nil, err
		}
	}
	entries := certList.TBSCertList.RevokedCertificates
	crl := &cachedCRL{url: distributionPoint, nextUpdate: certList.TBSCertList.NextUpdate, revoked: make(map[string]struct{}, len(entries))}
	for _, entry := range entries {
		crl.revoked[entry.SerialNumber.Text(16)] = struct{}{}
	}
	return crl, nil
}

// fetchIssuer returns the first issuer certificate that can be fetched, or nil.
func fetchIssuer(cert *x509.Certificate) *x509.Certificate {
	for _, issuerURL := range cert.IssuingCertificateURL {
		body, err := httpGet(issuerURL)
		if err != nil {
			continue
		}
		if block, _ := pem.Decode(body); block != nil {
			body = block.Bytes
		}
		if issuer, err := x509.ParseCertificate(body); err == nil {
			return issuer
		}
	}
	return nil
}

func httpGet(target string) ([]byte, error) {
	resp, err := revoke.HTTPClient.Get(target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusMultipleChoices {
		return nil, errors.New("unexpected status " + resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchedBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFetchedBody {
		return nil, errors.New("response body too large")
	}
	return body, nil
}
