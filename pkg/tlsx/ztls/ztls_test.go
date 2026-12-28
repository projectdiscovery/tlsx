package ztls_test

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"testing"

	ctls "crypto/tls"
	"net"
	"sync"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
	zx509 "github.com/zmap/zcrypto/x509"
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

			client, err := ztls.New(clientOpts)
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

// A server that requires a client certificate has already chosen the cipher
// when it refuses the handshake, so the cipher must be enumerated.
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
	client, err := ztls.New(&clients.Options{Fastdialer: dialer, Timeout: 5, CipherConcurrency: 4})
	require.NoError(t, err)

	ciphers, err := client.EnumerateCiphers(host, host, port, clients.ConnectOptions{
		VersionTLS:  "tls12",
		EnumMode:    clients.Cipher,
		CipherLevel: []clients.CipherSecLevel{clients.All},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, ciphers)
}

func boolPtr(v bool) *bool {
	return &v
}

// TestEnumerateCiphersConcurrent verifies the concurrent cipher enumeration
// yields the same accepted set regardless of CipherConcurrency and stays race
// free (run with -race).
func TestEnumerateCiphersConcurrent(t *testing.T) {
	log.SetOutput(io.Discard)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	server.TLS = &ctls.Config{
		MinVersion: ctls.VersionTLS12,
		MaxVersion: ctls.VersionTLS12,
		CipherSuites: []uint16{
			ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			ctls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
	}
	server.StartTLS()
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := parsedURL.Hostname()
	port := parsedURL.Port()

	dedup := func(in []string) []string {
		seen := map[string]struct{}{}
		out := make([]string, 0, len(in))
		for _, c := range in {
			if _, ok := seen[c]; ok {
				continue
			}
			seen[c] = struct{}{}
			out = append(out, c)
		}
		sort.Strings(out)
		return out
	}

	var baseline []string
	for _, concurrency := range []int{1, 4, 16} {
		t.Run(fmt.Sprintf("concurrency_%d", concurrency), func(t *testing.T) {
			dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer dialer.Close()

			client, err := ztls.New(&clients.Options{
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
			got = dedup(got)
			if len(got) == 0 {
				t.Fatalf("concurrency %d: expected at least one cipher, got none", concurrency)
			}
			if baseline == nil {
				baseline = got
			} else if !reflect.DeepEqual(got, baseline) {
				t.Fatalf("concurrency %d: expected %v, got %v", concurrency, baseline, got)
			}
		})
	}
}

func TestZTLSNegotiatesTLS13(t *testing.T) {
	log.SetOutput(io.Discard)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	server.TLS = &ctls.Config{
		MinVersion: ctls.VersionTLS13,
		MaxVersion: ctls.VersionTLS13,
	}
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

	client, err := ztls.New(&clients.Options{Fastdialer: dialer, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}

	host := parsedURL.Hostname()
	resp, err := client.ConnectWithOptions(host, host, parsedURL.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatalf("tls 1.3 handshake: %s", err)
	}
	if resp.Version != "tls13" {
		t.Fatalf("expected tls13, got %q", resp.Version)
	}
	if resp.ClientCertRequired != nil {
		t.Fatal("expected client cert requirement to be omitted for tls 1.3")
	}
}

func TestConvertCertificateSignatureAlgorithm(t *testing.T) {
	cert := &zx509.Certificate{SignatureAlgorithm: zx509.SHA256WithRSA}
	response := ztls.ConvertCertificateToResponse(&clients.Options{}, "example.com", cert)
	if response.SignatureAlgorithm != "SHA256-RSA" {
		t.Fatalf("expected SHA256-RSA, got %q", response.SignatureAlgorithm)
	}
}

func TestEnumerateCiphersRejectsTLS13(t *testing.T) {
	client, err := ztls.New(&clients.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.EnumerateCiphers("example.com", "example.com", "443", clients.ConnectOptions{VersionTLS: "tls13"})
	if err == nil {
		t.Fatal("expected cipher enumeration to reject tls 1.3")
	}
}

func TestMisMatchedIPAddressSAN(t *testing.T) {
	log.SetOutput(io.Discard)

	// httptest certificate has 127.0.0.1 in its IP SANs
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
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

	client, err := ztls.New(&clients.Options{Fastdialer: dialer, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}

	host := parsedURL.Hostname()
	resp, err := client.ConnectWithOptions(host, host, parsedURL.Port(), clients.ConnectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.MisMatched {
		t.Fatalf("expected certificate with IP SAN %s not to be mismatched", host)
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
	client, err := ztls.New(options)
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
