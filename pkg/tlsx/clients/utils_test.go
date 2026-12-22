package clients

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

// TestGetConnDoesNotMutateOptions guards the *Options shared by every scan
// worker: GetConn used to write its 5s default timeout into it, which races
// between hosts and leaves the caller's options changed.
func TestGetConnDoesNotMutateOptions(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close() //nolint:errcheck
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()
	options := &Options{Fastdialer: dialer}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := GetConn(context.Background(), "127.0.0.1", "127.0.0.1", port, options)
			if err == nil {
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()

	require.Zero(t, options.Timeout, "GetConn must not write the default timeout into shared options")
}
