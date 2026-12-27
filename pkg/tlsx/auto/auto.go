// Package auto implements an automatic fallback mechanism based tls
// client which uses both crypto/tls first and zcrypto/tls on tls errors.
package auto

import (
	"github.com/projectdiscovery/tlsx/pkg/output/stats"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/projectdiscovery/utils/errkit"
	errorutils "github.com/projectdiscovery/utils/errors" //nolint
	sliceutil "github.com/projectdiscovery/utils/slice"
	"go.uber.org/multierr"
)

// Client is a TLS grabbing client using auto fallback
type Client struct {
	tlsClient     *tls.Client
	ztlsClient    *ztls.Client
	opensslClient *openssl.Client
	options       *clients.Options
}

// New creates a new grabbing client using auto fallback
func New(options *clients.Options) (*Client, error) {
	if options == nil {
		return nil, errkit.New("options cannot be nil")
	}
	tlsClient, tlsErr := tls.New(options)
	ztlsClient, ztlsErr := ztls.New(options)
	opensslClient, opensslErr := openssl.New(options)

	if tlsErr != nil && ztlsErr != nil && (opensslErr != nil && !errorutils.IsAny(opensslErr, openssl.ErrNotAvailable)) { //nolint
		return nil, multierr.Combine(tlsErr, ztlsErr, opensslErr)
	}
	return &Client{tlsClient: tlsClient, ztlsClient: ztlsClient, opensslClient: opensslClient, options: options}, nil
}

// Connect connects to a host and grabs the response data
func (c *Client) ConnectWithOptions(hostname, ip, port string, options clients.ConnectOptions) (*clients.Response, error) {
	var response *clients.Response
	var err, ztlsErr, opensslErr error
	maxRetries := c.options.Retries
	if maxRetries < 3 {
		maxRetries = 3
	}
	retryCounter := 0
	if c.tlsClient == nil && c.ztlsClient == nil && c.opensslClient == nil {
		// logic to avoid infinite loop
		return nil, errkit.New("no tls client available available for auto mode")
	}
	if c.options.QUIC && (len(options.Ciphers) > 0 || len(c.options.Ciphers) > 0) {
		// ztls and openssl only speak tcp, so rejecting cipher-input must not
		// fall back to them
		return nil, errkit.Newf("%v is not supported with quic", "cipher-input")
	}
	var errStack error
	// stopped returns the error to give up with once the caller cancelled
	// the connection, so no further engine or retry is tried.
	stopped := func() error {
		if ctxErr := options.BaseContext().Err(); ctxErr != nil {
			return multierr.Combine(errStack, err, ztlsErr, opensslErr, ctxErr)
		}
		return nil
	}
	for retryCounter < maxRetries {
		if stopErr := stopped(); stopErr != nil {
			return nil, stopErr
		}
		if c.tlsClient != nil {
			if response, err = c.tlsClient.ConnectWithOptions(hostname, ip, port, options); err == nil {
				response.TLSConnection = "ctls"
				stats.IncrementCryptoTLSConnections()
				return response, nil
			}
			retryCounter++
			if stopErr := stopped(); stopErr != nil {
				return nil, stopErr
			}
		}
		if c.ztlsClient != nil {
			if response, ztlsErr = c.ztlsClient.ConnectWithOptions(hostname, ip, port, options); ztlsErr == nil {
				response.TLSConnection = "ztls"
				stats.IncrementZcryptoTLSConnections()
				return response, nil
			}
			retryCounter++
			if stopErr := stopped(); stopErr != nil {
				return nil, stopErr
			}
		}
		if c.opensslClient != nil {
			if response, opensslErr = c.opensslClient.ConnectWithOptions(hostname, ip, port, options); opensslErr == nil {
				response.TLSConnection = "openssl"
				stats.IncrementOpensslTLSConnections()
				return response, nil
			}
			if errorutils.IsAny(opensslErr, openssl.ErrNotAvailable) { //nolint
				opensslErr = nil
			}
			retryCounter++
			if stopErr := stopped(); stopErr != nil {
				return nil, stopErr
			}
		}
		errStack = multierr.Combine(errStack, err, ztlsErr, opensslErr)
	}
	if stopErr := stopped(); stopErr != nil {
		return nil, stopErr
	}
	return nil, errStack
}

func (c *Client) EnumerateCiphers(hostname, ip, port string, options clients.ConnectOptions) ([]string, error) {
	ciphersFound := []string{}

	allClients := []clients.Implementation{}
	if c.opensslClient != nil {
		allClients = append(allClients, c.opensslClient)
	}
	if c.ztlsClient != nil {
		allClients = append(allClients, c.ztlsClient)
	}
	if c.tlsClient != nil {
		allClients = append(allClients, c.tlsClient)
	}

	for _, v := range allClients {
		if options.BaseContext().Err() != nil {
			break
		}
		if res, _ := v.EnumerateCiphers(hostname, ip, port, options); len(res) > 0 {
			ciphersFound = append(ciphersFound, res...)
		}
	}

	//Dedupe and return
	return sliceutil.Dedupe(ciphersFound), options.BaseContext().Err()
}

// EnumerateGroups enumerates key exchange groups with ctls, the only engine
// that can restrict the groups it offers.
func (c *Client) EnumerateGroups(hostname, ip, port string, options clients.ConnectOptions) ([]string, error) {
	if c.tlsClient == nil {
		return nil, errkit.New("ctls client not available for group enumeration")
	}
	return c.tlsClient.EnumerateGroups(hostname, ip, port, options)
}

// SupportedTLSVersions returns the list of supported tls versions by all engines
func (c *Client) SupportedTLSVersions() ([]string, error) {
	return supportedTlsVersions, nil
}

// SupportedTLSCiphers returns the list of supported ciphers by all engines
func (c *Client) SupportedTLSCiphers() ([]string, error) {
	return allCiphersNames, nil
}
