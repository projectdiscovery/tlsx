package tlsx_test

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func startCountingTLSServer(t *testing.T) (host, port string, hits *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	countingLn := &countingListener{Listener: ln, hits: &count}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	_ = srv.Listener.Close()
	srv.Listener = countingLn
	srv.StartTLS()
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return u.Hostname(), u.Port(), &count
}

type countingListener struct {
	net.Listener
	hits *atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.hits.Add(1)
	}
	return conn, err
}

func startStubProxy(t *testing.T) (addr string, hits *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			_ = conn.Close()
		}
	}()
	return ln.Addr().String(), &count
}

func TestNewDefaultDialerUsesProxy(t *testing.T) {
	targetHost, targetPort, targetHits := startCountingTLSServer(t)
	proxyAddr, proxyHits := startStubProxy(t)

	for _, mode := range []string{"", "ctls", "ztls", "auto"} {
		t.Run("mode_"+mode, func(t *testing.T) {
			targetHits.Store(0)
			proxyHits.Store(0)

			opts := &clients.Options{
				ScanMode: mode,
				Proxy:    "socks5://" + proxyAddr,
				Retries:  1,
				Timeout:  2,
			}
			service, err := tlsx.New(opts)
			require.NoError(t, err)
			t.Cleanup(func() {
				if opts.Fastdialer != nil {
					opts.Fastdialer.Close()
				}
			})

			_, err = service.Connect(targetHost, targetHost, targetPort)
			require.Error(t, err)
			require.Greater(t, proxyHits.Load(), int32(0), "expected connection to be routed through proxy")
			require.Zero(t, targetHits.Load(), "expected target not to be dialed directly")
		})
	}
}

func TestNewDefaultDialerRejectsInvalidProxy(t *testing.T) {
	for _, raw := range []string{"://bad", "nosuchscheme://127.0.0.1:1"} {
		t.Run(raw, func(t *testing.T) {
			opts := &clients.Options{
				ScanMode: "ctls",
				Proxy:    raw,
				Timeout:  2,
			}
			service, err := tlsx.New(opts)
			require.Error(t, err)
			require.Nil(t, service)
			require.Nil(t, opts.Fastdialer)
		})
	}
}

func TestNewDefaultDialerUsesResolvers(t *testing.T) {
	emptyResolv := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(emptyResolv, nil, 0o600))
	t.Setenv("RESOLVERS_PATH", emptyResolv)

	targetHost, targetPort, targetHits := startCountingTLSServer(t)

	var dnsHits atomic.Int32
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	dnsServer := &dns.Server{
		PacketConn: packetConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			dnsHits.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(req)
			for _, q := range req.Question {
				if q.Qtype == dns.TypeA {
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{
							Name:   q.Name,
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    60,
						},
						A: net.ParseIP(targetHost),
					})
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })

	opts := &clients.Options{
		ScanMode:  "ctls",
		Resolvers: []string{packetConn.LocalAddr().String()},
		Retries:   1,
		Timeout:   2,
	}
	service, err := tlsx.New(opts)
	require.NoError(t, err)
	t.Cleanup(func() {
		if opts.Fastdialer != nil {
			opts.Fastdialer.Close()
		}
	})

	resp, err := service.Connect("custom-resolver.invalid", "", targetPort)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Greater(t, dnsHits.Load(), int32(0), "expected custom resolver to be queried")
	require.Greater(t, targetHits.Load(), int32(0), "expected resolved target to be reached")
}

func TestNewCallerFastdialerTakesPrecedence(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	opts := &clients.Options{
		ScanMode:   "ctls",
		Proxy:      "://ignored-when-fastdialer-provided",
		Fastdialer: dialer,
		Retries:    1,
		Timeout:    2,
	}
	service, err := tlsx.New(opts)
	require.NoError(t, err)
	require.Same(t, dialer, opts.Fastdialer)

	resp, err := service.Connect(u.Hostname(), u.Hostname(), u.Port())
	require.NoError(t, err)
	require.NotNil(t, resp)
}

func TestNewCleansUpDialerOnClientError(t *testing.T) {
	t.Run("client_constructor_error", func(t *testing.T) {
		opts := &clients.Options{
			ScanMode:      "ctls",
			CACertificate: filepath.Join(t.TempDir(), "missing-ca.pem"),
			Timeout:       2,
		}
		service, err := tlsx.New(opts)
		require.Error(t, err)
		require.Nil(t, service)
		require.Nil(t, opts.Fastdialer)
	})

	t.Run("group_enum_unsupported", func(t *testing.T) {
		opts := &clients.Options{
			ScanMode:      "ztls",
			TlsGroupsEnum: true,
			Timeout:       2,
		}
		service, err := tlsx.New(opts)
		require.Error(t, err)
		require.Nil(t, service)
		require.Nil(t, opts.Fastdialer)
	})
}

func TestFastdialerOptions(t *testing.T) {
	t.Run("timeout_overrides_default_when_positive", func(t *testing.T) {
		opts := &clients.Options{Timeout: 25}
		dialerOpts, err := opts.FastdialerOptions()
		require.NoError(t, err)
		require.Equal(t, 25*time.Second, dialerOpts.DialerTimeout)
		require.Nil(t, dialerOpts.ProxyDialer)
		require.True(t, dialerOpts.ResolversFile)
	})

	t.Run("zero_timeout_keeps_default", func(t *testing.T) {
		opts := &clients.Options{}
		dialerOpts, err := opts.FastdialerOptions()
		require.NoError(t, err)
		require.Equal(t, fastdialer.DefaultOptions.DialerTimeout, dialerOpts.DialerTimeout)
	})

	t.Run("resolvers_override_base", func(t *testing.T) {
		opts := &clients.Options{Resolvers: []string{"127.0.0.1:5353"}}
		dialerOpts, err := opts.FastdialerOptions()
		require.NoError(t, err)
		require.Equal(t, []string{"127.0.0.1:5353"}, dialerOpts.BaseResolvers)
		require.True(t, dialerOpts.ResolversFile)
	})

	t.Run("valid_proxy_sets_proxy_dialer", func(t *testing.T) {
		opts := &clients.Options{Proxy: "socks5://127.0.0.1:1080", Timeout: 15}
		dialerOpts, err := opts.FastdialerOptions()
		require.NoError(t, err)
		require.NotNil(t, dialerOpts.ProxyDialer)
		require.Equal(t, 15*time.Second, dialerOpts.DialerTimeout)
	})
}
