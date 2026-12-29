package clients

import (
	"bytes"
	"container/list"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

// maxRevocationFetches bounds the requests one certificate can cause. A
// certificate normally names one distribution point and one responder; one that
// names hundreds is spending the scanner's bandwidth on hosts of its choosing,
// so the check stops there and reports the status as unknown.
const maxRevocationFetches = 8

// maxOCSPResponse bounds the OCSP response read for one certificate. A response
// covering a single certificate is a few kilobytes.
const maxOCSPResponse = 64 << 10

var errRevocationBudget = errors.New("revocation check made too many requests")

// errRevocationUnverifiedShared reports a CRL shared by another certificate
// that does not meet this certificate's verification requirement, after this
// certificate's own fetch had already been tried.
var errRevocationUnverifiedShared = errors.New("shared CRL was not verified against this certificate's issuer")

// errRevocationNoIssuer reports a CRL that could not be checked against the
// issuer the certificate names, because no issuer certificate could be fetched.
var errRevocationNoIssuer = errors.New("revocation check could not fetch the issuer of the CRL")

// errRevocationCRLSignature reports a CRL whose signature does not match the
// issuer this certificate names. Another certificate's issuer may still verify
// the same CRL, so a waiter retries it under its own issuer.
var errRevocationCRLSignature = errors.New("CRL signature does not verify against this certificate's issuer")

// revocationCheck is the state of one certificate's revocation check: the
// certificate, the issuer fetched for it, and how much fetching it has caused.
type revocationCheck struct {
	cert *x509.Certificate
	now  time.Time
	// client fetches the URLs the certificate names, built from the options the
	// check was started with so the fetches leave the way the scan leaves
	client *http.Client
	// route is how this check leaves, so an in-flight fetch is shared only with
	// checks that leave the same way
	route         revocationRoute
	fetches       int
	issuer        *x509.Certificate
	issuerErr     error
	issuerChecked bool
}

func newRevocationCheck(options *Options, cert *x509.Certificate, now time.Time) *revocationCheck {
	return &revocationCheck{cert: cert, now: now, client: revocationClientFor(options), route: routeOf(options)}
}

// maxCachedIssuers and maxCachedIssuerBytes bound the issuer certificates kept
// by URL. A scan sees a handful of CAs, and this keeps a long scan from growing
// the map or the DER it retains without end.
const (
	maxCachedIssuers     = 1024
	maxCachedIssuerBytes = 4 << 20
)

// cachedIssuerEntry is one issuer kept by URL, costed by its URL and DER.
type cachedIssuerEntry struct {
	url  string
	cert *x509.Certificate
	cost int
}

// issuerFetch is one in-flight issuer fetch shared by checks on the same route.
type issuerFetch struct {
	done chan struct{}
	cert *x509.Certificate
	err  error
}

// issuerFetchKey identifies an in-flight issuer fetch by URL and route.
type issuerFetchKey struct {
	url   string
	route revocationRoute
}

// issuerCache keeps fetched issuer certificates by URL, so the certificates of
// one CA share one fetch instead of causing one each.
type issuerCache struct {
	mu       sync.Mutex
	bytes    int
	order    *list.List // front is the most recently used
	byURL    map[string]*list.Element
	inflight map[issuerFetchKey]*issuerFetch
	// onJoin, when set, runs as a waiter joins an in-flight fetch; tests use it
	// to know the waiter is in the shared path
	onJoin func()
}

func newIssuerCache() *issuerCache {
	return &issuerCache{order: list.New(), byURL: map[string]*list.Element{}, inflight: map[issuerFetchKey]*issuerFetch{}}
}

var issuers = newIssuerCache()

// cachedIssuer returns the issuer certificate already fetched from a URL.
func cachedIssuer(target string) *x509.Certificate {
	issuers.mu.Lock()
	defer issuers.mu.Unlock()
	element, ok := issuers.byURL[target]
	if !ok {
		return nil
	}
	issuers.order.MoveToFront(element)
	return element.Value.(*cachedIssuerEntry).cert
}

// storeIssuer keeps an issuer certificate fetched from a URL for the next
// certificate that names it. Least recently used entries are dropped first so
// a scan of many CAs still caches the ones it is using now.
func storeIssuer(target string, issuer *x509.Certificate) {
	if issuer == nil {
		return
	}
	cost := len(issuer.Raw) + len(target)
	if cost > maxCachedIssuerBytes {
		return
	}
	issuers.mu.Lock()
	defer issuers.mu.Unlock()
	if element, ok := issuers.byURL[target]; ok {
		issuers.removeIssuerLocked(element)
	}
	entry := &cachedIssuerEntry{url: target, cert: issuer, cost: cost}
	issuers.byURL[target] = issuers.order.PushFront(entry)
	issuers.bytes += entry.cost
	for issuers.order.Len() > maxCachedIssuers || issuers.bytes > maxCachedIssuerBytes {
		issuers.removeIssuerLocked(issuers.order.Back())
	}
}

func (c *issuerCache) removeIssuerLocked(element *list.Element) {
	entry := c.order.Remove(element).(*cachedIssuerEntry)
	delete(c.byURL, entry.url)
	c.bytes -= entry.cost
}

// beginIssuerFetch returns a cached issuer, or joins or starts the in-flight
// fetch for its URL on this route.
func (c *issuerCache) beginIssuerFetch(target string, route revocationRoute) (*x509.Certificate, *issuerFetch, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.byURL[target]; ok {
		c.order.MoveToFront(element)
		return element.Value.(*cachedIssuerEntry).cert, nil, false
	}
	key := issuerFetchKey{url: target, route: route}
	if call, ok := c.inflight[key]; ok {
		return nil, call, false
	}
	call := &issuerFetch{done: make(chan struct{})}
	c.inflight[key] = call
	return nil, call, true
}

func (c *issuerCache) finishIssuerFetch(target string, route revocationRoute, call *issuerFetch, issuer *x509.Certificate, err error) {
	c.mu.Lock()
	delete(c.inflight, issuerFetchKey{url: target, route: route})
	call.cert, call.err = issuer, err
	close(call.done)
	c.mu.Unlock()
}

// spend charges one request against the certificate's budget.
func (c *revocationCheck) spend() error {
	if c.fetches >= maxRevocationFetches {
		return errRevocationBudget
	}
	c.fetches++
	return nil
}

// issuerFor returns the certificate's issuer, fetching it from the URL the
// certificate names once, however many checks need it. A fetch the budget
// refused is reported rather than hidden, so a caller never goes on without a
// signature check it was owed.
func (c *revocationCheck) issuerFor() (*x509.Certificate, error) {
	if c.issuerChecked {
		return c.issuer, c.issuerErr
	}
	c.issuerChecked = true
	for _, issuerURL := range c.cert.IssuingCertificateURL {
		// an issuer already fetched for another certificate under the same CA is
		// the same certificate, and a scan of many hosts under one CA should not
		// pay one fetch per host for it
		issuer, err := c.sharedIssuer(issuerURL)
		if err != nil {
			if errors.Is(err, errRevocationBudget) {
				c.issuerErr = err
				return nil, err
			}
			continue
		}
		if issuer != nil {
			c.issuer = issuer
			return issuer, nil
		}
	}
	return nil, nil
}

// sharedIssuer fetches one issuer URL once for the checks on the same route,
// keeping a successful issuer for the next certificate naming it.
func (c *revocationCheck) sharedIssuer(target string) (*x509.Certificate, error) {
	cached, call, leader := issuers.beginIssuerFetch(target, c.route)
	if cached != nil {
		return cached, nil
	}
	if leader {
		issuer, err := c.fetchIssuer(target)
		issuers.finishIssuerFetch(target, c.route, call, issuer, err)
		return issuer, err
	}
	if issuers.onJoin != nil {
		issuers.onJoin()
	}
	<-call.done
	if errors.Is(call.err, errRevocationBudget) {
		// the leader's budget says nothing about this check's
		return c.fetchIssuer(target)
	}
	return call.cert, call.err
}

// fetchIssuer downloads and parses one issuer certificate, keeping it for the
// certificates under the same CA.
func (c *revocationCheck) fetchIssuer(target string) (*x509.Certificate, error) {
	body, err := c.get(target)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(body); block != nil {
		body = block.Bytes
	}
	issuer, err := x509.ParseCertificate(body)
	if err != nil {
		return nil, nil
	}
	storeIssuer(target, issuer)
	return issuer, nil
}

// get fetches a URL the certificate named, charged against its budget.
func (c *revocationCheck) get(target string) ([]byte, error) {
	if err := c.spend(); err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	return c.do(request, maxFetchedBody)
}

// do sends a request the certificate caused, carrying its budget through any
// redirect, and reads the response up to the bound for a body of its kind.
func (c *revocationCheck) do(request *http.Request, limit int64) ([]byte, error) {
	response, err := c.client.Do(request.WithContext(context.WithValue(request.Context(), revocationCheckKey{}, c)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode >= http.StatusMultipleChoices {
		return nil, errors.New("unexpected status " + response.Status)
	}
	return readBounded(response, limit)
}

// readBounded reads a response body, refusing one larger than limit.
func readBounded(response *http.Response, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("response body too large")
	}
	return body, nil
}

// ocsp checks the certificate against its OCSP responders, with the same
// outcome as the cfssl check it replaces: the status is unknown when no issuer
// can be fetched or no responder answers, and any status other than good counts
// as revoked.
func (c *revocationCheck) ocsp() (revoked, ok bool) {
	if len(c.cert.OCSPServer) == 0 {
		return false, true
	}
	issuer, err := c.issuerFor()
	if err != nil || issuer == nil {
		return false, false
	}
	request, err := ocsp.CreateRequest(c.cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
	if err != nil {
		return false, false
	}
	for _, responder := range c.cert.OCSPServer {
		body, err := c.ocspRequest(responder, request)
		if err != nil {
			continue
		}
		response, err := ocsp.ParseResponseForCert(body, c.cert, issuer)
		if err != nil {
			continue
		}
		return response.Status != ocsp.Good, true
	}
	return false, false
}

// ocspRequest sends one OCSP request to a responder the certificate named and
// reads a bounded response, the same way cfssl sent it: a GET carrying the
// request in the path when it is short enough, a POST when it is not.
func (c *revocationCheck) ocspRequest(responder string, request []byte) ([]byte, error) {
	if err := c.spend(); err != nil {
		return nil, err
	}
	var httpRequest *http.Request
	var err error
	if len(request) > 256 {
		httpRequest, err = http.NewRequest(http.MethodPost, responder, bytes.NewReader(request))
		if err == nil {
			httpRequest.Header.Set("Content-Type", "application/ocsp-request")
		}
	} else {
		httpRequest, err = http.NewRequest(http.MethodGet, responder+"/"+url.QueryEscape(base64.StdEncoding.EncodeToString(request)), nil)
	}
	if err != nil {
		return nil, err
	}
	body, err := c.do(httpRequest, maxOCSPResponse)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, errors.New("empty OCSP response")
	}
	return body, nil
}
