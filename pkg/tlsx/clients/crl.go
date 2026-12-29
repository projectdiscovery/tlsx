package clients

import (
	"container/list"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"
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
	mu       sync.Mutex
	entries  int
	order    *list.List // front is the most recently used
	byURL    map[string]*list.Element
	inflight map[crlFetchKey]*crlFetch
	limit    int
	// onJoin, when set, runs as a waiter joins an in-flight fetch; tests use it
	// to know the waiter is in the shared path
	onJoin func()
}

type cachedCRL struct {
	url        string
	nextUpdate time.Time
	revoked    map[string]struct{}
	// verified records that the CRL's signature was checked against its issuer,
	// so a certificate that can check it does not take another's unchecked copy.
	// verifiedBy is a fingerprint of the issuer whose signature was checked: a
	// CRL a URL serves can be signed by any CA, so the check only counts for
	// that issuer. A fingerprint rather than the certificate, because an issuer
	// response can be large and the cache's cost does not count it.
	verified   bool
	verifiedBy [32]byte
}

type crlFetch struct {
	done chan struct{}
	crl  *cachedCRL
	err  error
}

// crlFetchKey identifies an in-flight fetch: a CRL fetched through one scan's
// dialer and proxy is shared only with checks that leave the same way, so one
// scan's unreachable proxy is not another scan's answer.
type crlFetchKey struct {
	url   string
	route revocationRoute
}

func newCRLCache(limit int) *crlCache {
	return &crlCache{order: list.New(), byURL: map[string]*list.Element{}, inflight: map[crlFetchKey]*crlFetch{}, limit: limit}
}

var crls = newCRLCache(maxCachedCRLEntries)

// cost charges one entry for each cached CRL, so CRLs without revoked serials
// are still bounded.
func crlCost(crl *cachedCRL) int {
	return 1 + len(crl.revoked)
}

// get returns the cached CRL for url, unless it is missing, past its next
// update, or was verified by an issuer other than verifiedBy.
func (c *crlCache) get(url string, now time.Time, verifiedBy *[32]byte) *cachedCRL {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(url, now, verifiedBy)
}

func (c *crlCache) getLocked(url string, now time.Time, verifiedBy *[32]byte) *cachedCRL {
	element, ok := c.byURL[url]
	if !ok {
		return nil
	}
	crl := element.Value.(*cachedCRL)
	if !now.Before(crl.nextUpdate) {
		c.remove(element)
		return nil
	}
	if verifiedBy != nil && crl.verifiedBy != *verifiedBy {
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
func (c *crlCache) fetch(check *revocationCheck, url string, requireVerified bool) (*cachedCRL, error) {
	return c.fetchShared(check, url, requireVerified, true)
}

// fetchShared joins an in-flight fetch for the same URL. A shared result that
// does not meet this certificate's verification requirement is fetched again
// under this certificate's own check, once: a certificate that can check a
// CRL's signature does not take a copy another certificate took unchecked.
func (c *crlCache) fetchShared(check *revocationCheck, url string, requireVerified, retry bool) (*cachedCRL, error) {
	// a certificate that can check the signature only accepts a CRL checked
	// against the issuer it names, so the issuer is resolved before the cache is
	// consulted; issuerFor fetches it once for the whole check
	var verifiedBy *[32]byte
	if requireVerified {
		issuer, err := check.issuerFor()
		if err != nil {
			return nil, err
		}
		if issuer == nil {
			return nil, errRevocationNoIssuer
		}
		fingerprint := issuerFingerprint(issuer)
		verifiedBy = &fingerprint
	}
	c.mu.Lock()
	if crl := c.getLocked(url, check.now, verifiedBy); crl != nil {
		c.mu.Unlock()
		return crl, nil
	}
	key := crlFetchKey{url: url, route: check.route}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		if c.onJoin != nil {
			c.onJoin()
		}
		<-call.done
		unusable := call.err != nil && (errors.Is(call.err, errRevocationBudget) || errors.Is(call.err, errRevocationNoIssuer) || errors.Is(call.err, errRevocationCRLSignature))
		unverified := call.err == nil && verifiedBy != nil && (call.crl == nil || call.crl.verifiedBy != *verifiedBy)
		if retry && (unusable || unverified) {
			// the leader's result is not this certificate's answer, and this
			// certificate has not fetched anything yet: fetch under its own
			// check, once, so a succession of failed leaders cannot keep it
			// waiting
			return c.fetchShared(check, url, requireVerified, false)
		}
		if unverified {
			return nil, errRevocationUnverifiedShared
		}
		return call.crl, call.err
	}
	call := &crlFetch{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	crl, err := fetchCRL(check, url, requireVerified)
	if err == nil && check.now.Before(crl.nextUpdate) {
		c.put(crl)
	}

	c.mu.Lock()
	delete(c.inflight, key)
	call.crl, call.err = crl, err
	close(call.done)
	c.mu.Unlock()
	return crl, err
}

// issuerFingerprint identifies the certificate a CRL's signature was checked
// against, in a fixed size the cache can hold for every entry.
func issuerFingerprint(issuer *x509.Certificate) [32]byte {
	return sha256.Sum256(issuer.Raw)
}

// isRevokedByCRL checks cert against each of its CRL distribution points, the
// way cfssl does: LDAP URLs are skipped, and a CRL that cannot be fetched or
// whose signature does not verify against the issuer leaves the status unknown.
func isRevokedByCRL(options *Options, cert *x509.Certificate, now time.Time) (revoked, ok bool) {
	return newRevocationCheck(options, cert, now).crl()
}

// crl checks the certificate against each of its CRL distribution points, the
// way cfssl does: LDAP URLs are skipped, and a CRL that cannot be fetched or
// whose signature does not verify against the issuer leaves the status unknown.
func (c *revocationCheck) crl() (revoked, ok bool) {
	serial := c.cert.SerialNumber.Text(16)
	for _, distributionPoint := range c.cert.CRLDistributionPoints {
		if u, err := url.Parse(distributionPoint); err == nil && u.Scheme == "ldap" {
			continue
		}
		// a certificate that names an issuer can check a CRL's signature, so it
		// does not take a copy another certificate cached without checking
		requireVerified := len(c.cert.IssuingCertificateURL) > 0
		crl, err := crls.fetch(c, distributionPoint, requireVerified)
		if err != nil {
			return false, false
		}
		if _, found := crl.revoked[serial]; found {
			return true, true
		}
	}
	return false, true
}

func fetchCRL(check *revocationCheck, distributionPoint string, requireVerified bool) (*cachedCRL, error) {
	body, err := check.get(distributionPoint)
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
	issuer, err := check.issuerFor()
	if err != nil {
		// the budget refused the issuer fetch, so the signature cannot be
		// checked: report the status as unknown rather than trust the CRL
		return nil, err
	}
	verified := false
	var verifiedBy [32]byte
	if issuer != nil {
		if err := issuer.CheckCRLSignature(certList); err != nil { //nolint:staticcheck
			return nil, fmt.Errorf("%w: %v", errRevocationCRLSignature, err)
		}
		verified = true
		verifiedBy = issuerFingerprint(issuer)
	} else if requireVerified {
		// the certificate names an issuer, so its CRL has to be checked, and no
		// issuer could be fetched to check it: the status stays unknown rather
		// than resting on a signature nobody verified
		return nil, errRevocationNoIssuer
	}
	entries := certList.TBSCertList.RevokedCertificates
	crl := &cachedCRL{url: distributionPoint, nextUpdate: certList.TBSCertList.NextUpdate, revoked: make(map[string]struct{}, len(entries)), verified: verified, verifiedBy: verifiedBy}
	for _, entry := range entries {
		crl.revoked[entry.SerialNumber.Text(16)] = struct{}{}
	}
	return crl, nil
}
