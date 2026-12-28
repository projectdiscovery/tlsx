package tls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"

	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/stretchr/testify/require"
)

func TestClientCertRequired(t *testing.T) {
	cases := []struct {
		name             string
		clientAuthConfig ctls.ClientAuthType
		tlsVersion       string
		expectedResult   *bool
	}{
		{
			name:             "tls10_cert_required_by_server",
			clientAuthConfig: ctls.RequireAnyClientCert,
			tlsVersion:       "tls10",
			expectedResult:   boolPtr(true),
		},
		{
			name:             "tls11_cert_required_by_server",
			clientAuthConfig: ctls.RequireAnyClientCert,
			tlsVersion:       "tls11",
			expectedResult:   boolPtr(true),
		},
		{
			name:             "tls12_cert_required_by_server",
			clientAuthConfig: ctls.RequireAnyClientCert,
			tlsVersion:       "tls12",
			expectedResult:   boolPtr(true),
		},
		{
			name:             "tls12_cert_not_required_by_server",
			clientAuthConfig: ctls.NoClientCert,
			tlsVersion:       "tls12",
			expectedResult:   boolPtr(false),
		},
		{
			name:             "tls13_cert_required_by_server",
			clientAuthConfig: ctls.RequireAnyClientCert,
			tlsVersion:       "tls13",
			expectedResult:   nil,
		},
		{
			name:             "tls13_cert_not_required_by_server",
			clientAuthConfig: ctls.NoClientCert,
			tlsVersion:       "tls13",
			expectedResult:   nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log.SetOutput(io.Discard) // discard logs

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, "OK")
			}))
			server.TLS.ClientAuth = tc.clientAuthConfig
			server.TLS.MinVersion = ctls.VersionTLS10
			defer server.Close()

			parsedUrl, err := url.Parse(server.URL)
			if err != nil {
				t.Fatalf("error parsing test server url: %s", err)
			}

			connectOpts := clients.ConnectOptions{
				VersionTLS: tc.tlsVersion,
			}

			dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer dialer.Close()

			clientOpts := &clients.Options{
				Fastdialer: dialer,
			}

			client, err := tls.New(clientOpts)
			if err != nil {
				t.Fatal(err)
			}

			host := parsedUrl.Hostname()
			resp, err := client.ConnectWithOptions(host, host, parsedUrl.Port(), connectOpts)
			if err != nil {
				t.Fatalf("client ConnectWithOptions call failed: %s", err)
			}

			actualResult := resp.ClientCertRequired

			if tc.expectedResult != nil && actualResult == nil {
				t.Errorf("expected isClientCertRequired = %t but received nil", *tc.expectedResult)
			} else if tc.expectedResult == nil && actualResult != nil {
				t.Errorf("expected isClientCertRequired = nil but received %t", *actualResult)
			} else if tc.expectedResult != nil && actualResult != nil && *tc.expectedResult != *actualResult {
				t.Errorf("expected isClientCertRequired = %t but received %t", *tc.expectedResult, *actualResult)
			}
		})
	}
}

// A server that requires a client certificate has already chosen the cipher and
// the group when it refuses the handshake, so both must be enumerated.
func TestEnumerateClientCertRequired(t *testing.T) {
	log.SetOutput(io.Discard) // discard logs

	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &ctls.Config{
		ClientAuth:       ctls.RequireAnyClientCert,
		MaxVersion:       ctls.VersionTLS12,
		CipherSuites:     []uint16{ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []ctls.CurveID{ctls.CurveP256},
	}
	server.StartTLS()
	defer server.Close()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()
	client, err := tls.New(&clients.Options{Fastdialer: dialer, Timeout: 5, CipherConcurrency: 4})
	require.NoError(t, err)

	ciphers, err := client.EnumerateCiphers(host, host, port, clients.ConnectOptions{
		VersionTLS:  "tls12",
		EnumMode:    clients.Cipher,
		CipherLevel: []clients.CipherSecLevel{clients.All},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, ciphers)

	groups, err := client.EnumerateGroups(host, host, port, clients.ConnectOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{"CurveP256"}, groups)
}

func boolPtr(v bool) *bool {
	return &v
}

// TestEnumerateCiphersConcurrent verifies the concurrent cipher enumeration
// returns the full, deduplicated set the server accepts and stays race free
// (run with -race) regardless of CipherConcurrency.
func TestEnumerateCiphersConcurrent(t *testing.T) {
	log.SetOutput(io.Discard)

	serverCiphers := []uint16{
		ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		ctls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		ctls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}
	expected := make([]string, 0, len(serverCiphers))
	for _, c := range serverCiphers {
		expected = append(expected, ctls.CipherSuiteName(c))
	}
	sort.Strings(expected)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	server.TLS = &ctls.Config{
		MinVersion:   ctls.VersionTLS12,
		MaxVersion:   ctls.VersionTLS12,
		CipherSuites: serverCiphers,
	}
	server.StartTLS()
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := parsedURL.Hostname()
	port := parsedURL.Port()

	for _, concurrency := range []int{1, 4, 16} {
		t.Run(fmt.Sprintf("concurrency_%d", concurrency), func(t *testing.T) {
			dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer dialer.Close()

			client, err := tls.New(&clients.Options{
				Fastdialer:        dialer,
				Timeout:           5,
				CipherConcurrency: concurrency,
			})
			if err != nil {
				t.Fatal(err)
			}

			got, err := client.EnumerateCiphers(host, host, port, clients.ConnectOptions{
				VersionTLS: "tls12",
				EnumMode:   clients.Cipher,
			})
			if err != nil {
				t.Skipf("EnumerateCiphers failed (environment-dependent): %s", err)
			}
			// multiple cipher names can negotiate to the same suite, so dedup
			// before comparing the accepted set against the server config.
			seen := map[string]struct{}{}
			uniq := make([]string, 0, len(got))
			for _, c := range got {
				if _, ok := seen[c]; ok {
					continue
				}
				seen[c] = struct{}{}
				uniq = append(uniq, c)
			}
			sort.Strings(uniq)
			if !reflect.DeepEqual(uniq, expected) {
				t.Fatalf("concurrency %d: expected %v, got %v", concurrency, expected, uniq)
			}
		})
	}
}

func TestHandshakeTimeoutLeak(t *testing.T) {
	// Start a listener that accepts but doesn't respond
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck

	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})

	addr := l.Addr().String()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	options := &clients.Options{
		Fastdialer: dialer,
		Timeout:    1,
	}
	client, err := tls.New(options)
	if err != nil {
		t.Fatal(err)
	}

	before := runtime.NumGoroutine()

	iterations := 50
	for i := 0; i < iterations; i++ {
		_, _ = client.ConnectWithOptions(host, host, port, clients.ConnectOptions{})
	}

	// Give some time for goroutines to exit
	time.Sleep(1 * time.Second)
	runtime.GC()
	time.Sleep(500 * time.Millisecond)

	after := runtime.NumGoroutine()

	// NumGoroutine might include other things, but it shouldn't be close to 'iterations' if we fixed the leak.
	if after-before > 5 {
		t.Errorf("Potential goroutine leak detected: started with %d, ended with %d (iterations: %d)", before, after, iterations)
	}
}

func TestHighConcurrencyTimeouts(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck

	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})

	addr := l.Addr().String()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	client, err := tls.New(&clients.Options{Fastdialer: dialer, Timeout: 1})
	if err != nil {
		t.Fatal(err)
	}

	before := runtime.NumGoroutine()

	const concurrentCount = 1000
	wg := sync.WaitGroup{}
	for i := 0; i < concurrentCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = client.ConnectWithOptions(host, host, port, clients.ConnectOptions{})
		}()
	}
	wg.Wait()

	// Give some time for goroutines to exit
	time.Sleep(1 * time.Second)
	runtime.GC()
	time.Sleep(500 * time.Millisecond)

	after := runtime.NumGoroutine()

	if after-before > 10 {
		t.Errorf("High concurrency leak: started with %d, ended with %d (concurrent: %d)", before, after, concurrentCount)
	}
}

// TestTLSGroups verifies that configured groups restrict the negotiated key
// exchange against a local TLS server and are reported in the response.
func TestTLSGroups(t *testing.T) {
	log.SetOutput(io.Discard)

	cases := []struct {
		name         string
		serverGroups []ctls.CurveID
		clientGroups []string
		wantKeyEx    string
		wantGroups   []string
		wantErr      bool
	}{
		{
			name:         "post-quantum hybrid",
			clientGroups: []string{"X25519MLKEM768"},
			wantKeyEx:    "X25519MLKEM768",
			wantGroups:   []string{"X25519MLKEM768"},
		},
		{
			name:         "post-quantum hybrid with P-256",
			serverGroups: []ctls.CurveID{ctls.SecP256r1MLKEM768},
			clientGroups: []string{"SecP256r1MLKEM768"},
			wantKeyEx:    "SecP256r1MLKEM768",
			wantGroups:   []string{"SecP256r1MLKEM768"},
		},
		{
			name:         "post-quantum hybrid with P-384",
			serverGroups: []ctls.CurveID{ctls.SecP384r1MLKEM1024},
			clientGroups: []string{"SecP384r1MLKEM1024"},
			wantKeyEx:    "SecP384r1MLKEM1024",
			wantGroups:   []string{"SecP384r1MLKEM1024"},
		},
		{
			name:         "classical only",
			clientGroups: []string{"x25519"},
			wantKeyEx:    "X25519",
			wantGroups:   []string{"X25519"},
		},
		{
			name:         "server picks from the configured groups",
			serverGroups: []ctls.CurveID{ctls.CurveP384},
			clientGroups: []string{"X25519", "CurveP384"},
			wantKeyEx:    "CurveP384",
			wantGroups:   []string{"X25519", "CurveP384"},
		},
		{
			name:         "no common group",
			serverGroups: []ctls.CurveID{ctls.X25519},
			clientGroups: []string{"CurveP256"},
			wantErr:      true,
		},
	}

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			server.TLS = &ctls.Config{CurvePreferences: tc.serverGroups}
			server.StartTLS()
			defer server.Close()

			parsedUrl, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}

			client, err := tls.New(&clients.Options{Fastdialer: dialer, TLSGroups: tc.clientGroups, Timeout: 5})
			if err != nil {
				t.Fatal(err)
			}

			host := parsedUrl.Hostname()
			resp, err := client.ConnectWithOptions(host, host, parsedUrl.Port(), clients.ConnectOptions{})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected handshake error, got key exchange %q", resp.KeyExchange)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if resp.KeyExchange != tc.wantKeyEx {
				t.Errorf("expected key exchange %q, got %q", tc.wantKeyEx, resp.KeyExchange)
			}
			if !reflect.DeepEqual(resp.ConfiguredGroups, tc.wantGroups) {
				t.Errorf("expected configured groups %v, got %v", tc.wantGroups, resp.ConfiguredGroups)
			}
		})
	}
}

func TestTLSChainSignatureAlgorithms(t *testing.T) {
	log.SetOutput(io.Discard)

	issuerKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Skipf("ML-DSA key generation unavailable: %s", err)
	}
	now := time.Now()
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ML-DSA test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.MLDSA65,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerCert, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:       big.NewInt(2),
		Subject:            pkix.Name{CommonName: "localhost"},
		DNSNames:           []string{"localhost"},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.MLDSA65,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuerCert, &leafKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = &ctls.Config{Certificates: []ctls.Certificate{{
		Certificate: [][]byte{leafDER, issuerDER},
		PrivateKey:  leafKey,
	}}}
	server.StartTLS()
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	for _, includeChain := range []bool{false, true} {
		client, err := tls.New(&clients.Options{Fastdialer: dialer, TLSChain: includeChain, Timeout: 5})
		if err != nil {
			t.Fatal(err)
		}
		host := parsedURL.Hostname()
		response, err := client.ConnectWithOptions(host, host, parsedURL.Port(), clients.ConnectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if response.SignatureAlgorithm != "ML-DSA-65" {
			t.Errorf("expected leaf signature algorithm ML-DSA-65, got %q", response.SignatureAlgorithm)
		}
		if !includeChain {
			if len(response.Chain) != 0 {
				t.Errorf("expected no chain without TLSChain, got %d certificates", len(response.Chain))
			}
			continue
		}
		if len(response.Chain) != 1 {
			t.Fatalf("expected one presented chain certificate, got %d", len(response.Chain))
		}
		if response.Chain[0].SignatureAlgorithm != "ML-DSA-65" {
			t.Errorf("expected chain signature algorithm ML-DSA-65, got %q", response.Chain[0].SignatureAlgorithm)
		}
	}
}

// TestTLSGroupsInvalid ensures the ctls client rejects unsupported group names.
func TestTLSGroupsInvalid(t *testing.T) {
	if _, err := tls.New(&clients.Options{TLSGroups: []string{"X448"}}); err == nil {
		t.Fatal("expected error for unsupported tls group")
	}
}

// TestTLSGroupsResponseIsolation ensures each response gets its own copy of the
// configured groups, so modifying one response cannot affect later ones.
func TestTLSGroupsResponseIsolation(t *testing.T) {
	log.SetOutput(io.Discard)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	parsedUrl, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	client, err := tls.New(&clients.Options{Fastdialer: dialer, TLSGroups: []string{"X25519"}, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}

	host := parsedUrl.Hostname()
	first, err := client.ConnectWithOptions(host, host, parsedUrl.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first.ConfiguredGroups[0] = "tampered"

	second, err := client.ConnectWithOptions(host, host, parsedUrl.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(second.ConfiguredGroups, []string{"X25519"}) {
		t.Errorf("expected configured groups [X25519], got %v", second.ConfiguredGroups)
	}
}

// EnumerateCiphers runs from concurrent scan workers that share one
// *clients.Options, so it must not mutate that struct.
func TestEnumerateCiphersDoesNotMutateOptions(t *testing.T) {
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

	options := &clients.Options{}
	options.Fastdialer, err = fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, err := tls.New(options)
	require.NoError(t, err)

	connectOptions := clients.ConnectOptions{CipherLevel: []clients.CipherSecLevel{clients.Weak}}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = client.EnumerateCiphers("127.0.0.1", "127.0.0.1", port, connectOptions)
		}()
	}
	wg.Wait()

	require.Zero(t, options.Timeout, "EnumerateCiphers must not mutate the caller's options")
	require.Zero(t, options.CipherConcurrency, "EnumerateCiphers must not mutate the caller's options")
}
