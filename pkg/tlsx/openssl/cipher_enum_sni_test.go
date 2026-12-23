package openssl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func hasServerNameArg(args []string, want string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-servername" && args[i+1] == want {
			return true
		}
	}
	return false
}

func TestGetOpenSSLOptsCipherEnumSNI(t *testing.T) {
	client := &Client{options: &clients.Options{}}

	t.Run("defaults servername to hostname when SNI is empty", func(t *testing.T) {
		opts, err := client.getOpenSSLopts("vhost.example.com", "127.0.0.1", "443", clients.ConnectOptions{
			EnumMode:   clients.Cipher,
			VersionTLS: "tls12",
		})
		require.Nil(t, err)
		require.Equal(t, "vhost.example.com", opts.ServerName)

		args, argErr := opts.Args()
		require.NoError(t, argErr)
		require.True(t, hasServerNameArg(args, "vhost.example.com"), "expected -servername vhost.example.com in %v", args)
	})

	t.Run("preserves explicit SNI over hostname", func(t *testing.T) {
		opts, err := client.getOpenSSLopts("vhost.example.com", "127.0.0.1", "443", clients.ConnectOptions{
			EnumMode:   clients.Cipher,
			VersionTLS: "tls12",
			SNI:        "override.example.com",
		})
		require.Nil(t, err)
		require.Equal(t, "override.example.com", opts.ServerName)

		args, argErr := opts.Args()
		require.NoError(t, argErr)
		require.True(t, hasServerNameArg(args, "override.example.com"), "expected -servername override.example.com in %v", args)
		require.False(t, slices.Contains(args, "vhost.example.com"), "did not expect hostname in %v", args)
	})

	t.Run("omits servername when hostname and SNI are empty", func(t *testing.T) {
		opts, err := client.getOpenSSLopts("", "127.0.0.1", "443", clients.ConnectOptions{
			EnumMode:   clients.Cipher,
			VersionTLS: "tls12",
		})
		require.Nil(t, err)
		require.Empty(t, opts.ServerName)

		args, argErr := opts.Args()
		require.NoError(t, argErr)
		require.False(t, slices.Contains(args, "-servername"), "did not expect -servername in %v", args)
	})
}

func TestEnumerateCiphersDefaultsSNIToHostname(t *testing.T) {
	if !IsAvailable() {
		t.Skip("openssl binary not available")
	}

	const expectedSNI = "vhost.example.com"

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: expectedSNI},
		DNSNames:     []string{expectedSNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	serverCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != expectedSNI {
				return nil, fmt.Errorf("unexpected server name %q", hello.ServerName)
			}
			return &serverCert, nil
		},
	})
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()

	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	client, err := New(&clients.Options{Timeout: 5})
	if errors.Is(err, ErrNotAvailable) {
		t.Skip("openssl binary not available")
	}
	require.NoError(t, err)

	level := clients.Secure
	if len(clients.GetCiphersWithLevel(AllCiphersNames, level)) == 0 {
		level = clients.All
	}

	ciphers, err := client.EnumerateCiphers(expectedSNI, host, port, clients.ConnectOptions{
		EnumMode:    clients.Cipher,
		VersionTLS:  "tls12",
		CipherLevel: []clients.CipherSecLevel{level},
	})
	require.NoError(t, err)
	require.NotEmpty(t, ciphers)
}
