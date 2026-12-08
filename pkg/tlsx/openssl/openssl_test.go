package openssl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func TestGetCipherSuites(t *testing.T) {
	var ciphers []string
	var err error
	if ciphers, err = getCiphers(); err != nil {
		t.Error(err.Error())
	}
	if len(ciphers) < 5 {
		t.Errorf("Failed to get cipher suites got\n%v", ciphers)
	}
}

func TestResponse(t *testing.T) {
	testcases := []struct {
		Command     string
		ErrContains string // errors returned by openssl
		cert        *x509.Certificate
	}{
		// {"s_client -connect projectdiscovery.io:443 -tls1", "handshake failure", nil},
		{"s_client -connect scanme.sh:443", "", &x509.Certificate{Issuer: pkix.Name{Organization: []string{"pd"}, CommonName: "scanme"}}},
	}

	for _, v := range testcases {
		result, err := execOpenSSL(context.Background(), strings.Fields(v.Command))
		if err != nil {
			t.Errorf("failed to execute cmd:%v\ngot error %v", v.Command, err)
		}
		if v.ErrContains != "" && !strings.Contains(result.Stderr, v.ErrContains) {
			t.Errorf("openssl: expected %v but got %v", v.ErrContains, result.Stderr)
		}
		if v.cert != nil {
			ocert, err := parseCertificates(result.Stdout)
			if err != nil {
				t.Error(err.Error())
			}
			if ocert[0].Issuer.CommonName != v.cert.Issuer.CommonName {
				t.Errorf("expected %v but got %v", v.cert.Issuer.CommonName, ocert[0].Issuer.CommonName)
			}
		}
	}
}

func TestCertChain(t *testing.T) {
	opts := Options{
		Address:   "projectdiscovery.io:443",
		CertChain: true,
		Protocol:  TLSv1_3,
	}

	args, err := opts.Args()
	if err != nil {
		t.Error(err.Error())
	}

	result, err := execOpenSSL(context.Background(), args)
	if err != nil {
		t.Errorf("failed to execute cmd:%v\ngot error %v", result.Command, err)
	}

	xchain, err := parseCertificates(result.Stdout)
	if err != nil {
		t.Errorf("failed to parse certChain: %v", err.Error())
	}
	if len(xchain) < 2 {
		t.Errorf("certChain: expected at least 2 certs but got %v", len(xchain))
	}
}

func TestSessionData(t *testing.T) {
	versions := []string{"tls10", "tls11", "tls12"}
	for _, v := range versions {
		prot, err := getProtocol(v)
		require.Nil(t, err)
		opts := &Options{
			Address:  "scanme.sh:443",
			Protocol: prot,
		}
		resp, err := getResponse(context.TODO(), opts)
		if err != nil {
			t.Fatalf("failed to get openssl response: %v", err)
		}
		if resp.Session.getTLSVersion() != v {
			t.Errorf("expected tlsversion %v but got %v", v, resp.Session.getTLSVersion())
		}
	}
}

func TestParsing(t *testing.T) {
	/*
		Test Session Parsing and Certificate Parsing when response is malformed
	*/
	result, er := execOpenSSL(context.Background(), []string{"version"})
	if er != nil {
		t.Fatalf("failed to execute openssl: %v %v", er, *result)
	}
	resp, err := readSessionData(result.Stdout)
	if err == nil && resp.Protocol != "" {
		// this should fail since openssl only designed to parse s_client response
		t.Errorf("openssl: parsed unknown response can only parse s_client %v", *result)
	}
	opts := Options{
		Address:  "hackyourselffirst.com:443",
		Protocol: TLSv1,
	}
	args, err := opts.Args()
	if err != nil {
		t.Fatalf("failed to parse args %v", err)
	}
	result, er = execOpenSSL(context.TODO(), args)
	if er != nil {
		t.Fatalf("failed to execute openssl: %v %v", er, *result)
	}
	certs, err := parseCertificates(result.Stdout)
	// This case where certain servers impose minTLS Version
	// where connection is established but certificate is not sent to openssl client
	if len(certs) > 0 && certs != nil && err == nil {
		t.Fatalf("openssl: should fail but did not for case %v", *result)
	}
}

func TestClientCertRequired(t *testing.T) {
	cases := []struct {
		name             string
		clientAuthConfig tls.ClientAuthType
		tlsVersion       Protocols
		serverMinVersion uint16
		expectedResult   bool
	}{
		{
			name:             "tls12_cert_required_by_server",
			clientAuthConfig: tls.RequireAnyClientCert,
			tlsVersion:       TLSv1_2,
			serverMinVersion: tls.VersionTLS12,
			expectedResult:   true,
		},
		{
			name:             "tls12_cert_not_required_by_server",
			clientAuthConfig: tls.NoClientCert,
			tlsVersion:       TLSv1_2,
			serverMinVersion: tls.VersionTLS12,
			expectedResult:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log.SetOutput(io.Discard) // discard logs

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, "OK")
			}))

			server.TLS.ClientAuth = tc.clientAuthConfig
			server.TLS.MinVersion = tc.serverMinVersion
			defer server.Close()

			opts := Options{
				Address:  strings.TrimPrefix(server.URL, "https://"),
				Protocol: tc.tlsVersion,
			}

			args, err := opts.Args()
			if err != nil {
				t.Fatalf("failed to build args: %s", err)
			}

			result, err := execOpenSSL(context.Background(), args)
			if err != nil {
				t.Skipf("openssl execution failed (environment-dependent): %v", err)
			}
			if result == nil || result.Stderr == "" {
				t.Skip("openssl returned no output")
			}

			actualResult := isClientCertRequired(result.Stderr)
			if actualResult != tc.expectedResult {
				if tc.expectedResult && strings.Contains(result.Stderr, "handshake failure") {
					t.Skipf("openssl got generic handshake failure instead of specific cert alert (environment-dependent)")
				}
				t.Errorf("expected isClientCertRequired = %t but received %t\nstderr: %s", tc.expectedResult, actualResult, result.Stderr)
			}
		})
	}
}

func TestGetOpenSSLOptsCiphers(t *testing.T) {
	if len(AllCiphersNames) < 2 {
		t.Skip("need at least 2 openssl ciphers")
	}
	clientCipher := AllCiphersNames[0]
	connectCipher := AllCiphersNames[1]

	t.Run("falls back to client options ciphers", func(t *testing.T) {
		client := &Client{options: &clients.Options{Ciphers: []string{clientCipher}}}
		opts, err := client.getOpenSSLopts("example.com", "", "443", clients.ConnectOptions{})
		require.Nil(t, err)
		require.Equal(t, []string{clientCipher}, opts.Cipher)
	})

	t.Run("connect options ciphers override client options ciphers", func(t *testing.T) {
		client := &Client{options: &clients.Options{Ciphers: []string{clientCipher}}}
		opts, err := client.getOpenSSLopts("example.com", "", "443", clients.ConnectOptions{Ciphers: []string{connectCipher}})
		require.Nil(t, err)
		require.Equal(t, []string{connectCipher}, opts.Cipher)
	})

	t.Run("cipher enum mode ignores client options ciphers", func(t *testing.T) {
		client := &Client{options: &clients.Options{Ciphers: []string{clientCipher}}}
		opts, err := client.getOpenSSLopts("example.com", "", "443", clients.ConnectOptions{
			EnumMode:   clients.Cipher,
			VersionTLS: "tls12",
		})
		require.Nil(t, err)
		require.Empty(t, opts.Cipher)
	})

	t.Run("invalid client options cipher returns error", func(t *testing.T) {
		client := &Client{options: &clients.Options{Ciphers: []string{"NOT_A_VALID_CIPHER"}}}
		_, err := client.getOpenSSLopts("example.com", "", "443", clients.ConnectOptions{})
		require.NotNil(t, err)
	})
}

func TestMain(m *testing.M) {
	if !IsAvailable() {
		log.Print(ErrNotAvailable)
	} else {
		m.Run()
	}
}

// Scan workers share one *clients.Options, so ConnectWithOptions must not
// mutate that struct. EnumerateCiphers must also not depend on a previous
// ConnectWithOptions call having clamped the shared Timeout for it.
func TestSharedOptionsAreNotMutated(t *testing.T) {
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
	c := &Client{dialer: options.Fastdialer, options: options}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.ConnectWithOptions("127.0.0.1", "127.0.0.1", port, clients.ConnectOptions{})
		}()
	}
	wg.Wait()

	require.Zero(t, options.Timeout, "ConnectWithOptions must not mutate the caller's options")
}
