package ctlogs

import (
	"context"
	"errors"
	"math"
	"net/http"
	"sync/atomic"
	"time"

	ct "github.com/google/certificate-transparency-go"
	ctclient "github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/jsonclient"
	x509ct "github.com/google/certificate-transparency-go/x509"
)

// ClientOptions controls behaviour of a CTLogClient.
// All fields are optional – sensible defaults are applied when a value is not
// supplied.
type ClientOptions struct {
	// HTTPClient used for all outbound requests.
	HTTPClient *http.Client

	// MaxBackoff caps the exponential back-off duration (future milestone).
	MaxBackoff time.Duration

	// Sleep allows overriding the sleep behaviour (useful for testing).
	Sleep func(time.Duration)
}

// WithHTTPClient sets a custom HTTP client.
func WithHTTPClient(c *http.Client) func(*ClientOptions) {
	return func(o *ClientOptions) {
		o.HTTPClient = c
	}
}

// WithMaxBackoff customises the back-off ceiling (placeholder).
func WithMaxBackoff(d time.Duration) func(*ClientOptions) {
	return func(o *ClientOptions) {
		o.MaxBackoff = d
	}
}

// WithSleepFn customises the sleep function.
func WithSleepFn(sleepFn func(time.Duration)) func(*ClientOptions) {
	return func(o *ClientOptions) { o.Sleep = sleepFn }
}

// applyDefaults initialises zero-value fields of ClientOptions.
func (o *ClientOptions) applyDefaults() {
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if o.MaxBackoff == 0 {
		o.MaxBackoff = 60 * time.Second
	}
	// Leave Sleep nil when unset so GetEntries uses a cancellable time.Timer.
}

// CTLogClient is a thin wrapper over certificate-transparency-go's LogClient
// with room for future enhancements such as rate-limiting/back-off, statistics
// and instrumentation. It is safe for concurrent use.
type CTLogClient struct {
	info   CTLogInfo
	client *ctclient.LogClient
	opts   ClientOptions

	retryCounter *atomic.Uint64
}

// NewCTLogClient constructs a CTLogClient for the provided log definition.
// Option functions may be passed to modify behaviour.
func NewCTLogClient(info CTLogInfo, optFns ...func(*ClientOptions)) (*CTLogClient, error) {
	var opts ClientOptions
	for _, fn := range optFns {
		fn(&opts)
	}
	opts.applyDefaults()

	lc, err := ctclient.New(info.URL, opts.HTTPClient, jsonclient.Options{})
	if err != nil {
		return nil, err
	}

	return &CTLogClient{
		info:   info,
		client: lc,
		opts:   opts,
	}, nil
}

// Info returns metadata describing the CT log this client is connected to.
func (c *CTLogClient) Info() CTLogInfo {
	return c.info
}

// GetSTH fetches the latest Signed Tree Head.
func (c *CTLogClient) GetSTH(ctx context.Context) (*ct.SignedTreeHead, error) {
	return c.client.GetSTH(ctx)
}

// isPermanentCTError reports whether err represents a non-retryable HTTP 4xx
// response from a CT log server (excluding 408 Request Timeout and 429 Too Many
// Requests, which are transient).
func isPermanentCTError(err error) bool {
	var rspErr jsonclient.RspError
	if !errors.As(err, &rspErr) {
		return false
	}
	return rspErr.StatusCode >= http.StatusBadRequest &&
		rspErr.StatusCode < http.StatusInternalServerError &&
		rspErr.StatusCode != http.StatusRequestTimeout &&
		rspErr.StatusCode != http.StatusTooManyRequests
}

// parseRawEntries parses raw CT leaf entries individually so a single
// unparseable leaf does not abort the entire batch. Entries that fail fatally
// are replaced with a zero-valued placeholder ct.LogEntry{Index: index} (with
// nil Leaf.TimestampedEntry, X509Cert, and Precert) to preserve exact
// positional alignment and batch length for cursor advancement.
func parseRawEntries(start int64, raw []ct.LeafEntry) []ct.LogEntry {
	entries := make([]ct.LogEntry, len(raw))
	for i := range raw {
		if start < 0 || int64(i) > math.MaxInt64-start {
			return entries[:i]
		}
		index := start + int64(i)
		logEntry, err := ct.LogEntryFromLeaf(index, &raw[i])
		if x509ct.IsFatal(err) || logEntry == nil {
			entries[i] = ct.LogEntry{Index: index}
			continue
		}
		entries[i] = *logEntry
	}
	return entries
}

func hasEmptyLeafInput(raw []ct.LeafEntry) bool {
	for i := range raw {
		if len(raw[i].LeafInput) == 0 {
			return true
		}
	}
	return false
}

// GetEntries retrieves entries in the inclusive range [start, end].
// Individual entries that fail leaf or certificate parsing fatally are returned
// as zero-valued ct.LogEntry{Index: index} placeholders (with nil
// Leaf.TimestampedEntry, X509Cert, and Precert) so a malformed leaf cannot
// wedge progress. Callers should nil-check those fields before dereferencing.
func (c *CTLogClient) GetEntries(ctx context.Context, start, end uint64) ([]ct.LogEntry, error) {
	if end > math.MaxInt64 {
		return nil, errors.New("end exceeds int64 range")
	}
	if start > end {
		return nil, errors.New("start should be <= end")
	}

	backoff := NewBackoff(500*time.Millisecond, c.opts.MaxBackoff)

	for {
		resp, err := c.client.GetRawEntries(ctx, int64(start), int64(end))
		if err == nil {
			raw := resp.Entries
			maxEntries := end - start + 1
			if uint64(len(raw)) > maxEntries {
				raw = raw[:maxEntries]
			}
			if hasEmptyLeafInput(raw) {
				err = errors.New("ctlogs: entry missing leaf_input")
			} else {
				backoff.Reset()
				return parseRawEntries(int64(start), raw), nil
			}
		}

		// If context is done or the server returned a permanent 4xx error, propagate.
		if ctx.Err() != nil || isPermanentCTError(err) {
			return nil, err
		}

		if c.retryCounter != nil {
			c.retryCounter.Add(1)
		}

		// Wait then retry, but give up as soon as the context is cancelled so
		// shutdown does not have to sit out the whole backoff.
		wait := backoff.Next()
		if c.opts.Sleep == nil {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return nil, ctx.Err()
			}
			continue
		}
		slept := make(chan struct{})
		go func() {
			c.opts.Sleep(wait)
			close(slept)
		}()
		select {
		case <-slept:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
