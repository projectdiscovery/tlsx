package openssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func TestCertificatesWithoutLeaf(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf")}
	intermediate := &x509.Certificate{Raw: []byte("intermediate")}
	root := &x509.Certificate{Raw: []byte("root")}

	tests := []struct {
		name  string
		certs []*x509.Certificate
		leaf  *x509.Certificate
		want  []*x509.Certificate
	}{
		{name: "leaf first", certs: []*x509.Certificate{leaf, intermediate, root}, leaf: leaf, want: []*x509.Certificate{intermediate, root}},
		{name: "leaf absent", certs: []*x509.Certificate{intermediate, root}, leaf: leaf, want: []*x509.Certificate{intermediate, root}},
		{name: "nil leaf", certs: []*x509.Certificate{leaf, intermediate}, want: []*x509.Certificate{leaf, intermediate}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := certificatesWithoutLeaf(test.certs, test.leaf)
			if !reflect.DeepEqual(test.want, got) {
				t.Fatalf("expected chain %v, got %v", test.want, got)
			}
		})
	}
}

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
		resp, err := getResponse(context.TODO(), opts, false)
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
				t.Errorf("expected isClientCertRequired = %t but received %t\nstderr: %s", tc.expectedResult, actualResult, result.Stderr)
			}
		})
	}
}

func TestNewRejectsProxy(t *testing.T) {
	if !IsAvailable() {
		t.Skip("openssl binary not available")
	}
	client, err := New(&clients.Options{Proxy: "socks5://127.0.0.1:1080"})
	require.Nil(t, client)
	require.ErrorIs(t, err, ErrProxyNotSupported)
}

func TestNewRejectsALPN(t *testing.T) {
	if !IsAvailable() {
		t.Skip("openssl binary not available")
	}
	client, err := New(&clients.Options{ALPN: []string{"h2"}})
	require.Nil(t, client)
	require.ErrorIs(t, err, ErrALPNNotSupported)

	client, err = New(&clients.Options{})
	require.NoError(t, err)
	require.NotNil(t, client)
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

func TestConnectWithOptionsVerifyServerCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "OK")
	}))
	defer server.Close()

	host, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	require.NoError(t, err)

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: server.Certificate().Raw,
	})
	require.NoError(t, os.WriteFile(caPath, caPEM, 0600))

	t.Run("rejects untrusted certificate when verify-cert is enabled", func(t *testing.T) {
		client, err := New(&clients.Options{
			VerifyServerCertificate: true,
			Timeout:                 5,
		})
		require.NoError(t, err)

		resp, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "example.com"})
		require.Error(t, err)
		require.Nil(t, resp)
	})

	t.Run("accepts certificate trusted by custom CA when verify-cert is enabled", func(t *testing.T) {
		client, err := New(&clients.Options{
			VerifyServerCertificate: true,
			CACertificate:           caPath,
			Timeout:                 5,
		})
		require.NoError(t, err)

		resp, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "example.com"})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.True(t, resp.ProbeStatus)
	})

	t.Run("rejects mismatched hostname when verify-cert is enabled", func(t *testing.T) {
		client, err := New(&clients.Options{
			VerifyServerCertificate: true,
			CACertificate:           caPath,
			Timeout:                 5,
		})
		require.NoError(t, err)

		resp, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "wrong.invalid"})
		require.Error(t, err)
		require.Nil(t, resp)
	})

	t.Run("allows untrusted certificate when verify-cert is disabled", func(t *testing.T) {
		client, err := New(&clients.Options{
			VerifyServerCertificate: false,
			Timeout:                 5,
		})
		require.NoError(t, err)

		resp, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "example.com"})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.True(t, resp.ProbeStatus)
	})

	t.Run("fails fast when custom CA file cannot be read", func(t *testing.T) {
		client, err := New(&clients.Options{
			VerifyServerCertificate: true,
			CACertificate:           filepath.Join(t.TempDir(), "missing-ca.pem"),
			Timeout:                 5,
		})
		require.Error(t, err)
		require.Nil(t, client)
	})
}

// TLS chain output and verification must use certificates from the same handshake as the reported leaf.
func TestTLSChainAndVerificationUseCertificatesFromSameHandshake(t *testing.T) {
	newCert := func(tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl.NotBefore = time.Now().Add(-time.Hour)
		tmpl.NotAfter = time.Now().Add(time.Hour)
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert, key
	}
	newCA := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
	}
	root, rootKey := newCert(newCA(1, "root"), nil, nil)
	intermediate, intermediateKey := newCert(newCA(2, "intermediate"), root, rootKey)
	leaf, leafKey := newCert(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		DNSNames:     []string{"example.com"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, intermediate, intermediateKey)

	// The server rejects a second handshake for each test case.
	var handshakes atomic.Int32
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if handshakes.Add(1) > 1 {
				return nil, errors.New("handshake refused")
			}
			return &tls.Certificate{Certificate: [][]byte{leaf.Raw, intermediate.Raw}, PrivateKey: leafKey}, nil
		},
	})
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0600))
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	client, err := New(&clients.Options{TLSChain: true, Timeout: 5})
	require.NoError(t, err)

	resp, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "example.com"})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, "example.com", resp.SubjectAN[0])
	require.Len(t, resp.Chain, 1)
	require.Equal(t, "intermediate", resp.Chain[0].SubjectCN)
	require.Equal(t, int32(1), handshakes.Load())

	handshakes.Store(0)
	verifyClient, err := New(&clients.Options{VerifyServerCertificate: true, CACertificate: caPath, Timeout: 5})
	require.NoError(t, err)
	verifiedResponse, err := verifyClient.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "example.com"})
	require.NoError(t, err)
	require.NotNil(t, verifiedResponse)
	require.Equal(t, "example.com", verifiedResponse.SubjectAN[0])
	require.Empty(t, verifiedResponse.Chain)
	require.Equal(t, int32(1), handshakes.Load())
}

// The untrusted check looks at the chain without the server certificate, as
// ctls and ztls do, so a self-signed leaf alone does not set it.
func TestSelfSignedCALeafIsNotUntrustedWhenChainOutputOmitsLeaf(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	certTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example.com"},
		DNSNames:              []string{"example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600))
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	client, err := New(&clients.Options{
		VerifyServerCertificate: true,
		TLSChain:                true,
		CACertificate:           caPath,
		Timeout:                 5,
	})
	require.NoError(t, err)

	response, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "example.com"})
	require.NoError(t, err)
	require.NotNil(t, response)
	require.Equal(t, "example.com", response.SubjectCN)
	require.Empty(t, response.Chain)
	require.False(t, response.Untrusted)
}

func TestParseCertificatesWithInvalidChainCert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	certTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &key.PublicKey, key)
	require.NoError(t, err)

	output := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid intermediate")}))

	certs, err := parseCertificatesWithInvalidChainCerts(output)
	require.NoError(t, err)
	require.Len(t, certs, 1)
	require.Equal(t, certDER, certs[0].Raw)

	_, err = parseCertificates(output)
	require.Error(t, err)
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

// issueCert returns a certificate and key for cn. A nil parent produces a
// self-signed CA, the shape `openssl req -x509` writes by default; otherwise
// the certificate is a non-CA leaf issued by parent.
func issueCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyID := make([]byte, sha1.Size)
	_, _ = rand.Read(keyID)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(len(cn))),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SubjectKeyId:          keyID,
		DNSNames:              []string{"localhost"},
	}
	issuer, issuerKey := parent, parentKey
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
		tmpl.AuthorityKeyId = keyID
	}
	if issuer == nil {
		issuer, issuerKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// startTLSServer terminates TLS with leaf first and the issuers below it, and
// returns the address to scan.
func startTLSServer(t *testing.T, leaf *x509.Certificate, leafKey *rsa.PrivateKey, issuers ...*x509.Certificate) (string, string) {
	t.Helper()
	presented := tls.Certificate{PrivateKey: leafKey, Certificate: [][]byte{leaf.Raw}}
	for _, issuer := range issuers {
		presented.Certificate = append(presented.Certificate, issuer.Raw)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{presented}}
	server.StartTLS()
	t.Cleanup(server.Close)
	host, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	require.NoError(t, err)
	return host, port
}

// scanWithOpenSSL runs the openssl backend against the fixture, the way the
// runner does, with -tc enabled.
func scanWithOpenSSL(t *testing.T, host, port string) *clients.Response {
	t.Helper()
	options := &clients.Options{TLSChain: true}
	var err error
	options.Fastdialer, err = fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client := &Client{dialer: options.Fastdialer, options: options}
	response, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "localhost"})
	require.NoError(t, err)
	require.NotNil(t, response)
	return response
}

// -un must not depend on which backend answered. ctls and ztls hand
// IsUntrustedCA the intermediates only (PeerCertificates[1:] and zcrypto's
// Certificates[1:]); the openssl backend passed the whole s_client listing,
// which starts with the server's own certificate. A lone self-signed
// certificate therefore came back as [self-signed] on ctls and ztls and as
// [self-signed] [untrusted] on openssl, the backend -sm auto only reaches once
// both others have failed.
func TestUntrustedExcludesLeafCertificate(t *testing.T) {
	t.Run("self-signed leaf is not an untrusted CA", func(t *testing.T) {
		leaf, leafKey := issueCert(t, "localhost", true, nil, nil)
		host, port := startTLSServer(t, leaf, leafKey)

		response := scanWithOpenSSL(t, host, port)

		require.True(t, response.SelfSigned)
		require.False(t, response.Untrusted, "the leaf is reported by -ss, not by -un")
	})

	t.Run("untrusted root in the chain is still reported", func(t *testing.T) {
		root, rootKey := issueCert(t, "Local Test Root CA", true, nil, nil)
		leaf, leafKey := issueCert(t, "localhost", false, root, rootKey)
		host, port := startTLSServer(t, leaf, leafKey, root)

		response := scanWithOpenSSL(t, host, port)

		require.True(t, response.Untrusted)
	})
}

// Without -tc or certificate verification the chain comes from a second
// s_client run. A server that rotates certificates between the two handshakes
// answers that run with another leaf, which is still the server's own
// certificate and must not be judged as a chain CA.
func TestUntrustedExcludesLeafOfChainHandshake(t *testing.T) {
	root, rootKey := issueCert(t, "Local Test Root CA", true, nil, nil)
	first, firstKey := issueCert(t, "first.localhost", false, root, rootKey)
	second, secondKey := issueCert(t, "second.localhost", true, nil, nil)

	var handshakes atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	server.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if handshakes.Add(1) == 1 {
			return &tls.Certificate{PrivateKey: firstKey, Certificate: [][]byte{first.Raw}}, nil
		}
		return &tls.Certificate{PrivateKey: secondKey, Certificate: [][]byte{second.Raw}}, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	host, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	require.NoError(t, err)

	options := &clients.Options{}
	options.Fastdialer, err = fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client := &Client{dialer: options.Fastdialer, options: options}
	response, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{SNI: "localhost"})
	require.NoError(t, err)

	require.Equal(t, "first.localhost", response.SubjectCN)
	require.EqualValues(t, 2, handshakes.Load())
	require.False(t, response.Untrusted)
}

// TestOpenSSLSetupConfigInUserCache checks that the generated config does not
// depend on a fixed file name in the shared temp directory, which another user
// may own.
func TestOpenSSLSetupConfigInUserCache(t *testing.T) { //nolint:paralleltest // sets env vars and package globals
	if !IsAvailable() || IsLibreSSL {
		t.Skip("requires an OpenSSL (not LibreSSL) binary in PATH")
	}

	oldConf, oldLibre, oldTag := OPENSSL_CONF, IsLibreSSL, PkgTag

	t.Cleanup(func() { OPENSSL_CONF, IsLibreSSL, PkgTag = oldConf, oldLibre, oldTag })

	// A directory named openssl.cnf stands in for a file owned by another
	// user: writing to it fails even for root.
	tmp := t.TempDir()
	for _, env := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(env, tmp)
	}

	require.NoError(t, os.Mkdir(filepath.Join(tmp, "openssl.cnf"), 0o700))

	cache := t.TempDir()
	for _, env := range []string{"XDG_CACHE_HOME", "HOME", "LocalAppData"} {
		t.Setenv(env, cache)
	}

	cacheDir, err := os.UserCacheDir()
	require.NoError(t, err)

	require.Nil(t, openSSLSetup())
	require.NotEmpty(t, OPENSSL_CONF)
	require.True(t, strings.HasPrefix(OPENSSL_CONF, cacheDir+string(filepath.Separator)),
		"%s is not under %s", OPENSSL_CONF, cacheDir)

	content, err := os.ReadFile(OPENSSL_CONF)
	require.NoError(t, err)
	require.Equal(t, openSSLConfig, string(content))

	if runtime.GOOS != "windows" {
		info, err := os.Stat(OPENSSL_CONF)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}

// TestOpenSSLSetupNoUserCacheDir checks that setup falls back to a new file
// with a random name in the temp directory, never the shared fixed
// openssl.cnf, when the user cache directory is unknown or not writable.
func TestOpenSSLSetupNoUserCacheDir(t *testing.T) { //nolint:paralleltest // sets env vars and package globals
	if !IsAvailable() || IsLibreSSL {
		t.Skip("requires an OpenSSL (not LibreSSL) binary in PATH")
	}

	oldConf, oldLibre, oldTag := OPENSSL_CONF, IsLibreSSL, PkgTag

	t.Cleanup(func() { OPENSSL_CONF, IsLibreSSL, PkgTag = oldConf, oldLibre, oldTag })

	// A regular file where the cache dir should be makes it unwritable.
	notDir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notDir, nil, 0o600))

	for name, cache := range map[string]string{"unset": "", "unwritable": notDir} {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			for _, env := range []string{"TMPDIR", "TMP", "TEMP"} {
				t.Setenv(env, tmp)
			}

			// Another user's fixed config must not be used.
			require.NoError(t, os.Mkdir(filepath.Join(tmp, "openssl.cnf"), 0o700))

			for _, env := range []string{"XDG_CACHE_HOME", "HOME", "LocalAppData"} {
				t.Setenv(env, cache)
			}

			require.Nil(t, openSSLSetup())
			require.NotEmpty(t, OPENSSL_CONF)
			require.Equal(t, tmp, filepath.Dir(OPENSSL_CONF))
			require.NotEqual(t, "openssl.cnf", filepath.Base(OPENSSL_CONF))

			content, err := os.ReadFile(OPENSSL_CONF)
			require.NoError(t, err)
			require.Equal(t, openSSLConfig, string(content))

			if runtime.GOOS != "windows" {
				info, err := os.Stat(OPENSSL_CONF)
				require.NoError(t, err)
				require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			}
		})
	}
}

// A server that handles one connection at a time does not reach the handshake
// of s_client while another connection to it is open.
func TestConnectWithOptionsServerHandlingOneConnectionAtATime(t *testing.T) {
	leaf, leafKey := issueCert(t, "localhost", true, nil, nil)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{PrivateKey: leafKey, Certificate: [][]byte{leaf.Raw}}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}
	}()
	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	response := scanWithOpenSSL(t, host, port)

	require.Equal(t, host, response.IP)
	require.Equal(t, "localhost", response.SubjectCN)
}
