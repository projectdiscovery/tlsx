package tlsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/utils/errkit"
	errorutil "github.com/projectdiscovery/utils/errors" //nolint:staticcheck // the ctls backend wraps with this package
)

// timeoutErr is a net.Error that reports a timeout, the way a handshake that
// never gets an answer does.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// stubClient counts the attempts the retry loop makes. errs, when set, is the
// error for each attempt in order; a nil entry answers instead of failing.
type stubClient struct {
	attempts atomic.Int64
	err      error
	errs     []error
}

func (s *stubClient) ConnectWithOptions(hostname, ip, port string, options clients.ConnectOptions) (*clients.Response, error) {
	attempt := s.attempts.Add(1)
	if s.errs != nil {
		if int(attempt) <= len(s.errs) {
			if err := s.errs[attempt-1]; err != nil {
				return nil, err
			}
			return &clients.Response{Host: hostname, Port: port}, nil
		}
		return nil, errors.New("connection refused")
	}
	return nil, s.err
}

func (s *stubClient) EnumerateCiphers(hostname, ip, port string, options clients.ConnectOptions) ([]string, error) {
	return nil, nil
}

func (s *stubClient) SupportedTLSVersions() ([]string, error) { return nil, nil }
func (s *stubClient) SupportedTLSCiphers() ([]string, error)  { return nil, nil }

// TestTimeoutIsNotRetried keeps a stalled handshake from being paid for once per
// retry: the host did not answer inside the timeout, and asking it again with
// the same budget only multiplies the cost of the scan.
func TestTimeoutIsNotRetried(t *testing.T) {
	// the backends wrap the handshake error, and a wrapper hides the net.Error
	// from errors.As while keeping the deadline matchable
	stub := &stubClient{err: errorutil.NewWithTag("tlsx", "handshake").Wrap(fmt.Errorf("read tcp: %w", os.ErrDeadlineExceeded))} //nolint:staticcheck
	service := &Service{client: stub, scanMode: "ctls", options: &clients.Options{Retries: 3, Timeout: 1}}
	if _, err := service.ConnectWithOptions("example.test", "", "443", clients.ConnectOptions{}); err == nil {
		t.Fatal("expected the timeout to be reported")
	}
	if got := stub.attempts.Load(); got != 1 {
		t.Errorf("a timeout was attempted %d times, want 1", got)
	}
}

// TestDialTimeoutIsNotRetried covers the dial step: fastdialer gives the dial its
// own timeout context, so a dial that runs out of time arrives as
// context.DeadlineExceeded rather than as a net.Error, and it is the same silent
// host the handshake timeout describes.
func TestDialTimeoutIsNotRetried(t *testing.T) {
	stub := &stubClient{err: errkit.Wrap(&net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}, "could not dial address")}
	service := &Service{client: stub, scanMode: "ctls", options: &clients.Options{Retries: 3, Timeout: 1}}
	if _, err := service.ConnectWithOptions("example.test", "", "443", clients.ConnectOptions{}); err == nil {
		t.Fatal("expected the timeout to be reported")
	}
	if got := stub.attempts.Load(); got != 1 {
		t.Errorf("a dial timeout was attempted %d times, want 1", got)
	}
}

// TestOtherFailuresAreStillRetried guards the other side: a failure that can
// change between attempts keeps the configured number of attempts.
func TestOtherFailuresAreStillRetried(t *testing.T) {
	stub := &stubClient{err: errors.New("connection refused")}
	service := &Service{client: stub, scanMode: "ctls", options: &clients.Options{Retries: 3, Timeout: 1}}
	if _, err := service.ConnectWithOptions("example.test", "", "443", clients.ConnectOptions{}); err == nil {
		t.Fatal("expected the failure to be reported")
	}
	if got := stub.attempts.Load(); got != 3 {
		t.Errorf("a refused connection was attempted %d times, want 3", got)
	}
}
