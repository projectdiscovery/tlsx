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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gojarm "github.com/hdm/jarm-go"
)

func startTestTLSServer(t *testing.T) (string, int) {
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
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.(*tls.Conn).Handshake()
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

type failFirstDialer struct {
	drop atomic.Int32
}

func (d *failFirstDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	// Return nil conn for the first 3 pool dials (exact poolCount) while keeping
	// probe 0 blocked long enough for Acquire to time out.
	if d.drop.Add(1) <= poolCount {
		select {
		case <-time.After(1100 * time.Millisecond):
		case <-ctx.Done():
		}
		return nil, context.DeadlineExceeded
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, address)
}

func TestHashWithDialerContextKeepsProbeSlotsOnAcquireFailure(t *testing.T) {
	host, port := startTestTLSServer(t)
	probes := gojarm.GetProbes(host, port)
	addr := (&net.TCPAddr{IP: net.ParseIP(host), Port: port}).String()

	answers := make([]string, len(probes))
	for i := range poolCount {
		answers[i] = emptyProbeResult
	}
	for i := poolCount; i < len(probes); i++ {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("probe %d dial: %v", i, err)
		}
		_, _ = c.Write(gojarm.BuildProbe(probes[i]))
		buff := make([]byte, 1484)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = c.Read(buff)
		_ = c.Close()
		ans, err := gojarm.ParseServerHello(buff, probes[i])
		if err == nil {
			answers[i] = ans
		}
	}
	want := gojarm.RawHashToFuzzyHash(strings.Join(answers, ","))
	if want == gojarm.ZeroHash {
		t.Fatalf("test setup failed: expected nonzero reference hash, got ZeroHash (%s)", want)
	}
	shifted := gojarm.RawHashToFuzzyHash(strings.Join(answers[poolCount:], ","))
	t.Logf("answers[poolCount]=%q want=%s shifted=%s", answers[poolCount], want, shifted)
	if want == shifted {
		t.Fatalf("test setup failed: want == shifted == %q", want)
	}

	d := &failFirstDialer{}
	got, err := HashWithDialerContext(context.Background(), d, host, port, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Logf("got=%s", got)
	if got != want {
		t.Fatalf("jarm hash shifted slots on acquire failure: got %q (len=%d), want %q (len=%d)", got, len(got), want, len(want))
	}
}
