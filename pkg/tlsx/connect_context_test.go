package tlsx_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/jarm"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
)

// newSilentServer accepts connections and reads from them without ever
// answering, like a TLS server that never replies to the ClientHello.
func newSilentServer(t *testing.T) (host, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var mu sync.Mutex
	var conns []net.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func() { _, _ = conn.Read(make([]byte, 64<<10)) }()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		// wait for the accept loop so no connection is registered after the sweep
		<-acceptDone
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	host, port, err = net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	return host, port
}

// TestConnectContextStopsHandshake checks that cancelling the context ends a
// handshake that is still waiting for the server, long before the timeout.
func TestConnectContextStopsHandshake(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	host, port := newSilentServer(t)
	for _, mode := range []string{"ctls", "ztls", "auto", "openssl"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "openssl" && !openssl.IsAvailable() {
				t.Skip("openssl binary not available")
			}
			service, err := tlsx.New(&clients.Options{ScanMode: mode, Retries: 3, Timeout: 30, Fastdialer: dialer})
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err = service.ConnectContext(ctx, host, host, port)
			require.Error(t, err)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Less(t, time.Since(start), 5*time.Second, "the cancelled connection waited for the timeout")
		})
	}
}

// TestConnectContextStopsCipherEnumeration checks that cancelling the
// context stops cipher enumeration, which otherwise waits out the timeout for
// each cipher.
func TestConnectContextStopsCipherEnumeration(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	host, port := newSilentServer(t)
	for _, mode := range []string{"ctls", "ztls", "openssl"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "openssl" && !openssl.IsAvailable() {
				t.Skip("openssl binary not available")
			}
			client, err := newClient(mode, &clients.Options{Timeout: 30, CipherConcurrency: 1, Fastdialer: dialer})
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err = client.EnumerateCiphers(host, host, port, clients.ConnectOptions{
				VersionTLS:  "tls12",
				CipherLevel: []clients.CipherSecLevel{clients.All},
				EnumMode:    clients.Cipher,
				Context:     ctx,
			})
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Less(t, time.Since(start), 5*time.Second, "cipher enumeration kept going after the context was cancelled")
		})
	}
}

// TestConnectContextKeepsWorkingConnections checks that a context that is
// not cancelled changes nothing for a server that answers.
func TestConnectContextKeepsWorkingConnections(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	for _, mode := range []string{"ctls", "ztls", "auto"} {
		t.Run(mode, func(t *testing.T) {
			service, err := tlsx.New(&clients.Options{ScanMode: mode, Retries: 1, Timeout: 5, Fastdialer: dialer})
			require.NoError(t, err)
			resp, err := service.ConnectContext(context.Background(), u.Hostname(), u.Hostname(), u.Port())
			require.NoError(t, err)
			require.NotNil(t, resp)
		})
	}
}

func newClient(mode string, options *clients.Options) (clients.Implementation, error) {
	if mode == "ztls" {
		return ztls.New(options)
	}
	if mode == "openssl" {
		return openssl.New(options)
	}
	return tls.New(options)
}

// newFailThenSilentServer closes the first connections so ctls and ztls fail
// fast, then keeps later connections open without answering so openssl waits
// for the context.
func newFailThenSilentServer(t *testing.T, failCount int) (host, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var mu sync.Mutex
	var conns []net.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		accepted := 0
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted++
			if accepted <= failCount {
				_ = conn.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func() { _, _ = conn.Read(make([]byte, 64<<10)) }()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	host, port, err = net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	return host, port
}

// TestAutoReportsContextAfterOpenSSL checks that automatic mode returns the
// context error when cancellation ends its last openssl attempt.
func TestAutoReportsContextAfterOpenSSL(t *testing.T) {
	if !openssl.IsAvailable() {
		t.Skip("openssl binary not available")
	}
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	host, port := newFailThenSilentServer(t, 2)
	service, err := tlsx.New(&clients.Options{ScanMode: "auto", Retries: 1, Timeout: 30, Fastdialer: dialer})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = service.ConnectContext(ctx, host, host, port)
	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 5*time.Second, "the cancelled connection waited for the timeout")
}

// TestEnumerationReportsCancellation checks that an enumeration cut short by
// the context says so, instead of returning a partial list as a success.
func TestEnumerationReportsCancellation(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	host, port := newSilentServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts := clients.ConnectOptions{
		VersionTLS:  "tls12",
		CipherLevel: []clients.CipherSecLevel{clients.All},
		EnumMode:    clients.Cipher,
		Context:     ctx,
	}
	for _, mode := range []string{"ctls", "ztls"} {
		t.Run(mode, func(t *testing.T) {
			client, err := newClient(mode, &clients.Options{Timeout: 30, CipherConcurrency: 1, Fastdialer: dialer})
			require.NoError(t, err)
			_, err = client.EnumerateCiphers(host, host, port, opts)
			require.ErrorIs(t, err, context.Canceled)
		})
	}
	t.Run("ctls groups", func(t *testing.T) {
		client, err := tls.New(&clients.Options{Timeout: 30, Fastdialer: dialer})
		require.NoError(t, err)
		_, err = client.EnumerateGroups(host, host, port, opts)
		require.ErrorIs(t, err, context.Canceled)
	})
}

// TestEnumerationWithoutContextSucceeds checks that a finished enumeration
// with no context still returns a nil error.
func TestEnumerationWithoutContextSucceeds(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	client, err := tls.New(&clients.Options{Timeout: 5, Fastdialer: dialer})
	require.NoError(t, err)
	ciphers, err := client.EnumerateCiphers(u.Hostname(), u.Hostname(), u.Port(), clients.ConnectOptions{
		VersionTLS:  "tls12",
		CipherLevel: []clients.CipherSecLevel{clients.All},
		EnumMode:    clients.Cipher,
	})
	require.NoError(t, err)
	require.NotEmpty(t, ciphers)
}

// TestJarmContextStopsProbes checks that cancelling the context ends a JARM
// probe that is waiting on a server that never answers.
func TestJarmContextStopsProbes(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	host, portStr := newSilentServer(t)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = jarm.HashWithDialerContext(ctx, dialer, host, port, 30)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 5*time.Second, "the JARM probe waited for the timeout")
}
