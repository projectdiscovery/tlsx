package ztls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
	zx509 "github.com/zmap/zcrypto/x509"
)

func TestConvertCertificateToResponseAlgorithms(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ztls.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := zx509.ParseCertificate(der)
	require.NoError(t, err)

	response := ConvertCertificateToResponse(&clients.Options{}, "ztls.test", cert)
	require.NotNil(t, response)
	require.Equal(t, "ECDSA", response.PublicKeyAlgorithm)
	require.Equal(t, 256, response.PublicKeyBits)
	require.Equal(t, "ECDSA-SHA256", response.SignatureAlgorithm)
}

func TestConvertCertificateToResponseSubjectANIncludesIPAddresses(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ip-san.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"ip-san.example.com", "*.wild.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("2001:db8::5")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := zx509.ParseCertificate(der)
	require.NoError(t, err)

	response := ConvertCertificateToResponse(&clients.Options{}, "10.0.0.5", cert)
	require.NotNil(t, response)
	require.Equal(t, []string{"ip-san.example.com", "*.wild.example.com", "10.0.0.5", "2001:db8::5"}, response.SubjectAN)
	require.False(t, response.MisMatched)
	require.Equal(t, []string{"ip-san.example.com", "*.wild.example.com"}, cert.DNSNames)
}

func TestConvertCertificateToResponseSubjectANOnlyIPAddresses(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("192.168.1.10")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := zx509.ParseCertificate(der)
	require.NoError(t, err)

	response := ConvertCertificateToResponse(&clients.Options{}, "192.168.1.10", cert)
	require.NotNil(t, response)
	require.Equal(t, []string{"192.168.1.10"}, response.SubjectAN)
}

func TestConvertCertificateToResponseDomainsSkipIPAddresses(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "ip-san.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"ip-san.example.com", "*.wild.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("2001:db8::5")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := zx509.ParseCertificate(der)
	require.NoError(t, err)

	response := ConvertCertificateToResponse(&clients.Options{DisplayDns: true}, "10.0.0.5", cert)
	require.NotNil(t, response)
	require.ElementsMatch(t, []string{"ip-san.example.com", "wild.example.com"}, response.Domains)
}
