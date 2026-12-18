package openssl

import (
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

func TestClientInitDialerConcurrent(t *testing.T) {
	c := &Client{}
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	dialers := make([]*fastdialer.Dialer, workers)
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			defer wg.Done()
			if err := c.initDialer(); err != nil {
				errs <- err
				return
			}
			dialers[i] = c.dialer
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.NotNil(t, c.dialer)
	for i := range dialers {
		require.Same(t, c.dialer, dialers[i])
	}
}
