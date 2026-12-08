package clients

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
)

// Scan workers share one *Options, so GetConn must default the timeout on a
// local value and leave the caller's options untouched (run with -race).
func TestGetConnDoesNotMutateOptions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	opts := &Options{Fastdialer: dialer}
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := GetConn(context.Background(), "127.0.0.1", "", port, opts)
			if err == nil {
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()

	if opts.Timeout != 0 {
		t.Fatalf("shared options were modified: Timeout=%d", opts.Timeout)
	}
}
