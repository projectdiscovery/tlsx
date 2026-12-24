package jarm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	gojarm "github.com/hdm/jarm-go"
)

type recordingDialer struct {
	mu    sync.Mutex
	addrs []string
}

func (d *recordingDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, network, address)
}

func (d *recordingDialer) addresses() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.addrs))
	copy(out, d.addrs)
	return out
}

func startSNIRecordingTLSServer(t *testing.T) (string, int, func() []string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	var (
		mu   sync.Mutex
		snis []string
	)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			snis = append(snis, hello.ServerName)
			mu.Unlock()
			return nil, nil
		},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var (
		connsMu sync.Mutex
		conns   []net.Conn
		wg      sync.WaitGroup
	)
	acceptDone := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
		wg.Wait()
	})

	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(snis))
		copy(out, snis)
		return out
	}
}

func TestHashWithDialerAndSNIContext(t *testing.T) {
	tests := []struct {
		name    string
		sni     string
		wantSNI func(dialHost string) string
	}{
		{
			name:    "explicit SNI separated from dial host",
			sni:     "vhost.example.com",
			wantSNI: func(string) string { return "vhost.example.com" },
		},
		{
			name:    "empty SNI falls back to dial host",
			sni:     "",
			wantSNI: func(dialHost string) string { return dialHost },
		},
		{
			name:    "trailing dot stripped from SNI",
			sni:     "vhost.example.com.",
			wantSNI: func(string) string { return "vhost.example.com" },
		},
	}

	t.Run("empty host returns error", func(t *testing.T) {
		dialer := &recordingDialer{}
		_, err := HashWithDialerAndSNIContext(context.Background(), dialer, "", 443, "vhost.example.com", 5)
		if err == nil {
			t.Fatal("expected error for empty host, got nil")
		}
		if len(dialer.addresses()) != 0 {
			t.Fatalf("expected zero dial attempts for empty host, got %v", dialer.addresses())
		}
	})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host, port, getSNIs := startSNIRecordingTLSServer(t)
			wantAddr := net.JoinHostPort(host, strconv.Itoa(port))
			wantSNI := tc.wantSNI(host)
			dialer := &recordingDialer{}

			hash, err := HashWithDialerAndSNIContext(context.Background(), dialer, host, port, tc.sni, 5)
			if err != nil {
				t.Fatalf("HashWithDialerAndSNIContext() error = %v", err)
			}
			if len(hash) != len(gojarm.ZeroHash) || hash == gojarm.ZeroHash {
				t.Fatalf("expected non-zero 62-char JARM hash, got %q (len=%d)", hash, len(hash))
			}

			addrs := dialer.addresses()
			if len(addrs) < 10 {
				t.Fatalf("expected at least 10 dial attempts, got %d", len(addrs))
			}
			for i, addr := range addrs {
				if addr != wantAddr {
					t.Fatalf("dial[%d] = %q, want %q", i, addr, wantAddr)
				}
			}

			snis := getSNIs()
			if len(snis) != 10 {
				t.Fatalf("expected 10 ClientHello probes, got %d (%v)", len(snis), snis)
			}
			for i, got := range snis {
				if got != wantSNI {
					t.Fatalf("probe[%d] SNI = %q, want %q", i, got, wantSNI)
				}
			}
		})
	}
}
