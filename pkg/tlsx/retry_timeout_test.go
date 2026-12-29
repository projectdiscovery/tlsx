package tlsx

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	errorutil "github.com/projectdiscovery/utils/errors" //nolint:staticcheck // the ctls backend wraps with this package
)

// timeoutErr is a net.Error that reports a timeout, the way a handshake that
// never gets an answer does.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// stubClient counts the attempts the retry loop makes.
type stubClient struct {
	attempts atomic.Int64
	err      error
}

func (s *stubClient) ConnectWithOptions(hostname, ip, port string, options clients.ConnectOptions) (*clients.Response, error) {
	s.attempts.Add(1)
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

// A dial that times out is not a handshake that used its budget: a lost SYN can
// clear on the next attempt, so the configured attempts stay.
func TestDialTimeoutIsStillRetried(t *testing.T) {
	stub := &stubClient{err: errorutil.NewWithTag("tlsx", "dial").Wrap(timeoutErr{})} //nolint:staticcheck
	service := &Service{client: stub, scanMode: "ctls", options: &clients.Options{Retries: 3, Timeout: 1}}
	if _, err := service.ConnectWithOptions("example.test", "", "443", clients.ConnectOptions{}); err == nil {
		t.Fatal("expected the timeout to be reported")
	}
	if got := stub.attempts.Load(); got != 3 {
		t.Errorf("a dial timeout was attempted %d times, want 3", got)
	}
}
