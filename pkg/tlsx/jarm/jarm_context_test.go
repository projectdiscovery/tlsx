package jarm

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type cancelOnWriteDeadlineDialer struct {
	cancel context.CancelFunc
}

func (d *cancelOnWriteDeadlineDialer) Dial(context.Context, string, string) (net.Conn, error) {
	return &cancelOnWriteDeadlineConn{
		cancel:       d.cancel,
		closed:       make(chan struct{}),
		callbackDone: make(chan struct{}),
	}, nil
}

// cancelOnWriteDeadlineConn cancels the context once its write deadline is set
// and waits for the AfterFunc callback to run before applying the deadline.
type cancelOnWriteDeadlineConn struct {
	cancel        context.CancelFunc
	cancelOnce    sync.Once
	callbackOnce  sync.Once
	closed        chan struct{}
	callbackDone  chan struct{}
	mu            sync.Mutex
	writeDeadline time.Time
	readDeadline  time.Time
}

func (c *cancelOnWriteDeadlineConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	dl := c.readDeadline
	c.mu.Unlock()
	if dl.IsZero() {
		<-c.closed
		return 0, net.ErrClosed
	}
	timer := time.NewTimer(time.Until(dl))
	defer timer.Stop()
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case <-timer.C:
		return 0, context.DeadlineExceeded
	}
}

func (c *cancelOnWriteDeadlineConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (c *cancelOnWriteDeadlineConn) Close() error {
	c.cancelOnce.Do(func() {
		close(c.closed)
	})
	c.signalCallback()
	return nil
}

func (c *cancelOnWriteDeadlineConn) LocalAddr() net.Addr  { return testAddr("local") }
func (c *cancelOnWriteDeadlineConn) RemoteAddr() net.Addr { return testAddr("remote") }

func (c *cancelOnWriteDeadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.mu.Unlock()
	c.signalCallback()
	return nil
}

func (c *cancelOnWriteDeadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *cancelOnWriteDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.cancel()
	<-c.callbackDone
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *cancelOnWriteDeadlineConn) signalCallback() {
	c.callbackOnce.Do(func() { close(c.callbackDone) })
}

type testAddr string

func (a testAddr) Network() string { return "tcp" }
func (a testAddr) String() string  { return string(a) }

func TestHashWithDialerContextCancellationDuringProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := time.Now()
	_, err := HashWithDialerContext(ctx, &cancelOnWriteDeadlineDialer{cancel: cancel}, "127.0.0.1", 443, 1)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 600*time.Millisecond {
		t.Fatalf("probe waited %v after cancellation", elapsed)
	}
}
