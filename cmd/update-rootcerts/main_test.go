package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func generateTestCertPEM(t *testing.T) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-root-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestUpdateRootCertsRejectsInvalidResponses(t *testing.T) {
	t.Parallel()

	validCert := generateTestCertPEM(t)
	validBundle := bytes.Repeat(validCert, minExpectedRootCerts)
	malformedCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("corrupt-der")})

	cases := []struct {
		name   string
		status int
		body   []byte
	}{
		{
			name:   "malformed PEM certificate",
			status: http.StatusOK,
			body:   malformedCert,
		},
		{
			name:   "malformed certificate appended to valid bundle",
			status: http.StatusOK,
			body:   append(append([]byte{}, validBundle...), malformedCert...),
		},
		{
			name:   "empty 200 OK response",
			status: http.StatusOK,
			body:   nil,
		},
		{
			name:   "HTML 200 OK response",
			status: http.StatusOK,
			body:   []byte("<html><body>temporary error page</body></html>"),
		},
		{
			name:   "truncated bundle below minimum threshold",
			status: http.StatusOK,
			body:   validCert,
		},
		{
			name:   "non-200 HTTP status",
			status: http.StatusBadGateway,
			body:   validBundle,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			t.Cleanup(srv.Close)

			existing := []byte("existing-root-certs-sentinel\n")
			outPath := filepath.Join(t.TempDir(), "root-certs.pem")
			require.NoError(t, os.WriteFile(outPath, existing, 0o600))

			count, err := updateRootCerts(srv.URL, outPath)
			require.Error(t, err)
			require.Zero(t, count)

			got, readErr := os.ReadFile(outPath)
			require.NoError(t, readErr)
			require.Equal(t, existing, got, "existing output file must remain untouched on validation failure")
		})
	}
}

func TestUpdateRootCertsWritesValidBundle(t *testing.T) {
	t.Parallel()

	bundle := bytes.Repeat(generateTestCertPEM(t), minExpectedRootCerts)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bundle)
	}))
	t.Cleanup(srv.Close)

	outPath := filepath.Join(t.TempDir(), "root-certs.pem")
	require.NoError(t, os.WriteFile(outPath, []byte("old-bundle\n"), 0o600))

	count, err := updateRootCerts(srv.URL, outPath)
	require.NoError(t, err)
	require.Equal(t, minExpectedRootCerts, count)

	got, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, bundle, got)
}

func TestFetchRootCertsWrapsTransportError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close()

	_, err := fetchRootCerts(srv.URL)
	require.Error(t, err)
	require.NotNil(t, errors.Unwrap(err), "fetch error should wrap the underlying transport error")
}
