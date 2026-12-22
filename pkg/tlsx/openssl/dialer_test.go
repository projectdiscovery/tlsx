package openssl

import (
	"context"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// TestConcurrentConnectInitializesDialerOnce checks that concurrent calls on a
// client created without a fastdialer share one lazily initialized dialer.
func TestConcurrentConnectInitializesDialerOnce(t *testing.T) {
	for i := 0; i < 10; i++ {
		c, err := New(&clients.Options{})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := make(chan struct{})
		var wg sync.WaitGroup
		for j := 0; j < 8; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = c.ConnectWithOptions("127.0.0.1", "127.0.0.1", "1", clients.ConnectOptions{Context: ctx})
			}()
		}
		close(start)
		wg.Wait()
		if c.dialer != nil {
			c.dialer.Close()
		}
	}
}

func TestNewKeepsProvidedDialer(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	c, err := New(&clients.Options{Fastdialer: dialer})
	require.NoError(t, err)
	require.Same(t, dialer, c.dialer)
}
