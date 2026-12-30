package tlsx_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/auto"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
	zx509 "github.com/zmap/zcrypto/x509"
)

func TestNilOptions(t *testing.T) {
	t.Run("tlsx.New", func(t *testing.T) {
		svc, err := tlsx.New(nil)
		require.Nil(t, svc)
		require.Error(t, err)
	})

	t.Run("tlsx.ValidateQUIC", func(t *testing.T) {
		err := tlsx.ValidateQUIC(nil)
		require.Error(t, err)
	})

	t.Run("tls.New", func(t *testing.T) {
		c, err := tls.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("ztls.New", func(t *testing.T) {
		c, err := ztls.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("auto.New", func(t *testing.T) {
		c, err := auto.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("openssl.New", func(t *testing.T) {
		c, err := openssl.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("clients.GetConn", func(t *testing.T) {
		conn, err := clients.GetConn(t.Context(), "127.0.0.1", "127.0.0.1", "443", nil)
		require.Nil(t, conn)
		require.Error(t, err)
	})
}

// The certificate helpers have no error to return, so nil options behave like
// the zero value.
func TestNilOptionsCertificateHelpers(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nil-options.test"},
		DNSNames:     []string{"nil-options.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	zcert, err := zx509.ParseCertificate(der)
	require.NoError(t, err)

	t.Run("clients.IsTLSRevoked", func(t *testing.T) {
		require.False(t, clients.IsTLSRevoked(nil, cert))
	})

	t.Run("clients.IsZTLSRevoked", func(t *testing.T) {
		require.False(t, clients.IsZTLSRevoked(nil, zcert))
		require.False(t, clients.IsZTLSRevoked(nil, &zx509.Certificate{}), "unparsable certificate")
	})

	t.Run("clients.Convertx509toResponse", func(t *testing.T) {
		want := clients.Convertx509toResponse(&clients.Options{}, "nil-options.test", cert, false)
		require.Equal(t, want, clients.Convertx509toResponse(nil, "nil-options.test", cert, false))
	})

	t.Run("ztls.ConvertCertificateToResponse", func(t *testing.T) {
		want := ztls.ConvertCertificateToResponse(&clients.Options{}, "nil-options.test", zcert)
		require.Equal(t, want, ztls.ConvertCertificateToResponse(nil, "nil-options.test", zcert))
	})
}
