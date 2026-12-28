package clients

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

// revocationCheck is the state of one certificate's revocation check: the
// certificate, the issuer fetched for it, and how much fetching it has caused.
type revocationCheck struct {
	cert          *x509.Certificate
	now           time.Time
	fetches       int
	issuer        *x509.Certificate
	issuerChecked bool
}

func newRevocationCheck(cert *x509.Certificate, now time.Time) *revocationCheck {
	return &revocationCheck{cert: cert, now: now}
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
// certificate names once, however many checks need it.
func (c *revocationCheck) issuerFor() *x509.Certificate {
	if c.issuerChecked {
		return c.issuer
	}
	c.issuerChecked = true
	for _, issuerURL := range c.cert.IssuingCertificateURL {
		body, err := c.get(issuerURL)
		if err != nil {
			continue
		}
		if block, _ := pem.Decode(body); block != nil {
			body = block.Bytes
		}
		if issuer, err := x509.ParseCertificate(body); err == nil {
			c.issuer = issuer
			return issuer
		}
	}
	return nil
}

// get fetches a URL the certificate named, charged against its budget.
func (c *revocationCheck) get(target string) ([]byte, error) {
	if err := c.spend(); err != nil {
		return nil, err
	}
	return httpGet(target)
}

// ocsp checks the certificate against its OCSP responders, with the same
// outcome as the cfssl check it replaces: the status is unknown when no issuer
// can be fetched or no responder answers, and any status other than good counts
// as revoked.
func (c *revocationCheck) ocsp() (revoked, ok bool) {
	if len(c.cert.OCSPServer) == 0 {
		return false, true
	}
	issuer := c.issuerFor()
	if issuer == nil {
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
	var response *http.Response
	var err error
	if len(request) > 256 {
		response, err = revocationHTTPClient.Post(responder, "application/ocsp-request", bytes.NewReader(request))
	} else {
		response, err = revocationHTTPClient.Get(responder + "/" + url.QueryEscape(base64.StdEncoding.EncodeToString(request)))
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxOCSPResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxOCSPResponse {
		return nil, errors.New("OCSP response too large")
	}
	return body, nil
}
