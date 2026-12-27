package clients

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsMisMatchedCert(t *testing.T) {
	type args struct {
		host  string   // actual host name
		names []string // cert names + alternate names
	}

	tests := []struct {
		args args
		want bool
	}{
		{args{host: "target.com", names: []string{"target.com"}}, false},
		{args{host: "target.com", names: []string{"other-target.com", "target.com"}}, false},
		{args{host: "subdomain.target.com", names: []string{"*.target.com", "other-target.com"}}, false},
		{args{host: "foo.example.net", names: []string{"*.example.net"}}, false},
		{args{host: "aaábçdë.ext", names: []string{"AaÁBçdë.ext"}}, false},

		{args{host: "baz1.example.net", names: []string{"baz*.example.net"}}, false},
		{args{host: "foobaz.example.net", names: []string{"*baz.example.net"}}, false},
		{args{host: "buzz.example.net", names: []string{"b*z.example.net"}}, false},

		// A host written as a fully qualified name, with a trailing dot, is
		// the same host. Only the host is normalized: a certificate name is
		// taken as written, so a name with a trailing dot is another name, and
		// an empty or root host must not match an empty name.
		{args{host: "target.com.", names: []string{"target.com"}}, false},
		{args{host: "foo.target.com.", names: []string{"*.target.com"}}, false},
		{args{host: "other.com.", names: []string{"target.com"}}, true},
		{args{host: "target.com", names: []string{"target.com."}}, true},
		{args{host: "foo.target.com", names: []string{"*.target.com."}}, true},
		{args{host: ".", names: []string{""}}, true},
		{args{host: "", names: []string{""}}, true},
		{args{host: ".", names: []string{"."}}, true},

		// multilevel domains
		{args{host: "xyz.subdomain.target.com", names: []string{"*.target.com"}}, true},
		{args{host: "xyz.subdomain.target.com", names: []string{"*.subdomain.target.com"}}, false},

		// ip addresses
		{args{host: "1.1.1.1", names: []string{"1.1.1.1", "cloudflare-dns.com"}}, false},
		{args{host: "2606:4700:4700:0:0:0:0:1111", names: []string{"2606:4700:4700::1111"}}, false},
		{args{host: "[2606:4700:4700::1111]", names: []string{"2606:4700:4700::1111"}}, false},
		{args{host: "fe80::1%eth0", names: []string{"fe80::1"}}, false},
		{args{host: "[fe80::1%eth0]", names: []string{"fe80::1"}}, false},
		{args{host: "[2001:db8::1]", names: []string{"2001:db8::2"}}, true},
		{args{host: "192.168.1.1", names: []string{"*.168.1.1"}}, true},

		// negative scenarios
		{args{host: "evil.example.com", names: []string{"**foo.example.com"}}, true},
		{args{host: "ab.example.com", names: []string{"a*b*c.example.com"}}, true},
		{args{host: "abc.example.com", names: []string{"*a*c.example.com"}}, true},
		{args{host: "bar.foo.example.net", names: []string{"*.example.net"}}, true},
		{args{host: "target.com", names: []string{"other-target.com"}}, true},
		{args{host: "target.com", names: []string{"*-target.com"}}, true},
		{args{host: "target.com", names: []string{"target.*m"}}, true},

		{args{host: "*.target.com", names: []string{"other-target.com", "target.com", "subdomain.target.*"}}, true},
		{args{host: "*.com", names: []string{"other-target.com", "subdomain.target.com"}}, true},
		{args{host: "subdomain.target.com", names: []string{"other-target.com", "subdomain.target.*"}}, true},
		{args{host: "subdomain.target.com", names: []string{"subdomain.*.com", "other-target.com"}}, true},
	}

	for _, test := range tests {
		testName := fmt.Sprintf("(%s vs [%s])", test.args.host, strings.Join(test.args.names, ","))
		t.Run(testName, func(t *testing.T) {
			got := IsMisMatchedCert(test.args.host, test.args.names)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestConvertx509toResponseMisMatchedIP(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cloudflare-dns.com"},
		DNSNames:     []string{"cloudflare-dns.com", "one.one.one.one"},
		IPAddresses:  []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2606:4700:4700::1111")},
	}

	assert.False(t, Convertx509toResponse(&Options{}, "1.1.1.1", cert, false).MisMatched)
	assert.False(t, Convertx509toResponse(&Options{}, "2606:4700:4700::1111", cert, false).MisMatched)
	assert.True(t, Convertx509toResponse(&Options{}, "8.8.8.8", cert, false).MisMatched)
}

func Test_matchWildCardToken(t *testing.T) {
	tests := []struct {
		nameToken string
		hostToken string
		want      bool
	}{
		{"b*z", "buzz", true},
		{"*buzz", "foobuzz", true},
		{"foo*", "foobuzz", true},
		{"*", "foo", true},
		{"subdomain", "subdomain", true},
		{"foo*", "buzz", false},
		{"*buzz", "foo", false},
		{"api*", "API1", true},
		{"*Buzz", "foobuzz", true},
		{"b*Z", "BUZZ", true},
		{"ab*ba", "aba", false},
		{"ab*ba", "abba", true},
		{"**foo", "anything", false},
		{"a*b*c", "abc", false},
		{"*a*", "bac", false},
	}
	for _, test := range tests {
		testName := fmt.Sprintf("'%s' -> '%s'", test.nameToken, test.hostToken)
		t.Run(testName, func(t *testing.T) {
			assert.Equal(t, test.want, matchWildCardToken(test.nameToken, test.hostToken))
		})
	}
}

func TestIsSelfSigned(t *testing.T) {
	tests := []struct {
		name          string
		authorityKeyID []byte
		subjectKeyID   []byte
		SANs          []string
		want          bool
	}{
		{
			name:          "Traditional self-signed: empty authority key ID",
			authorityKeyID: []byte{},
			subjectKeyID:   []byte{0x01, 0x02, 0x03},
			SANs:          []string{"example.com"},
			want:          true,
		},
		{
			name:          "Traditional self-signed: matching key IDs",
			authorityKeyID: []byte{0x01, 0x02, 0x03},
			subjectKeyID:   []byte{0x01, 0x02, 0x03},
			SANs:          []string{"example.com"},
			want:          true,
		},
		{
			name:          "Legitimate intermediate CA: different key IDs, no SANs",
			authorityKeyID: []byte{0x01, 0x02, 0x03},
			subjectKeyID:   []byte{0x04, 0x05, 0x06},
			SANs:          []string{},
			want:          false,
		},
		{
			name:          "Poorly generated self-signed: no authority key ID and no SANs",
			authorityKeyID: []byte{},
			subjectKeyID:   []byte{0x01, 0x02, 0x03},
			SANs:          []string{},
			want:          true,
		},
		{
			name:          "Normal certificate: different key IDs with SANs",
			authorityKeyID: []byte{0x01, 0x02, 0x03},
			subjectKeyID:   []byte{0x04, 0x05, 0x06},
			SANs:          []string{"example.com", "*.example.com"},
			want:          false,
		},
		{
			name:          "Normal certificate: different key IDs with single SAN",
			authorityKeyID: []byte{0x01, 0x02, 0x03},
			subjectKeyID:   []byte{0x04, 0x05, 0x06},
			SANs:          []string{"example.com"},
			want:          false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := IsSelfSigned(test.authorityKeyID, test.subjectKeyID, test.SANs)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestIsUntrustedCA(t *testing.T) {
	// Helper function to create a test certificate
	createTestCert := func(isCA bool, subjectKeyID, authorityKeyID []byte, dnsNames []string) *x509.Certificate {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		template := x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject: pkix.Name{
				CommonName: "Test Certificate",
			},
			NotBefore:             time.Now(),
			NotAfter:              time.Now().Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  isCA,
			SubjectKeyId:          subjectKeyID,
			AuthorityKeyId:        authorityKeyID,
			DNSNames:              dnsNames,
		}
		
		if isCA {
			template.KeyUsage |= x509.KeyUsageCertSign
		}
		
		certDER, _ := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
		cert, _ := x509.ParseCertificate(certDER)
		return cert
	}

	tests := []struct {
		name  string
		certs []*x509.Certificate
		want  bool
	}{
		{
			name: "Legitimate intermediate CA: different key IDs, no SANs",
			certs: []*x509.Certificate{
				createTestCert(true, []byte{0x04, 0x05, 0x06}, []byte{0x01, 0x02, 0x03}, []string{}),
			},
			want: false, // Should NOT be untrusted
		},
		{
			name: "Self-signed CA with empty authority key ID",
			certs: []*x509.Certificate{
				createTestCert(true, []byte{0x01, 0x02, 0x03}, []byte{}, []string{"example.com"}),
			},
			want: true, // Should be untrusted
		},
		{
			name: "Self-signed CA with matching key IDs",
			certs: []*x509.Certificate{
				createTestCert(true, []byte{0x01, 0x02, 0x03}, []byte{0x01, 0x02, 0x03}, []string{"example.com"}),
			},
			want: true, // Should be untrusted
		},
		{
			name: "Poorly generated self-signed CA: no authority key ID and no SANs",
			certs: []*x509.Certificate{
				createTestCert(true, []byte{0x01, 0x02, 0x03}, []byte{}, []string{}),
			},
			want: true, // Should be untrusted
		},
		{
			name: "End-entity certificate (not CA)",
			certs: []*x509.Certificate{
				createTestCert(false, []byte{0x01, 0x02, 0x03}, []byte{}, []string{"example.com"}),
			},
			want: false, // Should NOT be untrusted (not a CA)
		},
		{
			name: "Multiple certificates with legitimate intermediate CA",
			certs: []*x509.Certificate{
				createTestCert(false, []byte{0x07, 0x08, 0x09}, []byte{0x04, 0x05, 0x06}, []string{"example.com"}), // End-entity
				createTestCert(true, []byte{0x04, 0x05, 0x06}, []byte{0x01, 0x02, 0x03}, []string{}),                // Intermediate CA
			},
			want: false, // Should NOT be untrusted
		},
		{
			name: "Multiple certificates with self-signed CA",
			certs: []*x509.Certificate{
				createTestCert(false, []byte{0x07, 0x08, 0x09}, []byte{0x04, 0x05, 0x06}, []string{"example.com"}), // End-entity
				createTestCert(true, []byte{0x01, 0x02, 0x03}, []byte{0x01, 0x02, 0x03}, []string{}),                // Self-signed CA
			},
			want: true, // Should be untrusted
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := IsUntrustedCA(test.certs)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestIsTLSRevokedSkippedUnlessEnabled(t *testing.T) {
	// Unreachable CRL URL: if the -revoked guard regresses, this would attempt a network fetch.
	cert := &x509.Certificate{
		CRLDistributionPoints: []string{"http://127.0.0.1:1/should-not-fetch.crl"},
	}

	assert.False(t, IsTLSRevoked(&Options{}, cert))
	assert.True(t, IsTLSRevoked(&Options{HardFail: true}, cert))
	assert.False(t, IsTLSRevoked(&Options{Revoked: true}, nil))
	assert.True(t, IsTLSRevoked(&Options{Revoked: true, HardFail: true}, nil))
}

func TestIsMisMatchedCertWildcardCase(t *testing.T) {
	assert.False(t, IsMisMatchedCert("API1.EXAMPLE.COM", []string{"api*.example.com"}))
	assert.True(t, IsMisMatchedCert("aba.example.com", []string{"ab*ba.example.com"}))
}

func TestIsTLSRevokedStatus(t *testing.T) {
	const goodSerial, revokedSerial = 1, 2
	now := time.Now()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer := &x509.Certificate{KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(revokedSerial), RevocationTime: now.Add(-time.Hour)},
		},
	}, issuer, key)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ca.crl" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(crl)
	}))
	defer server.Close()

	const day = 24 * time.Hour
	tests := []struct {
		name         string
		serial       int64
		notBefore    time.Duration
		notAfter     time.Duration
		crlPath      string
		want         bool
		wantHardFail bool
	}{
		{"valid, not revoked", goodSerial, -day, day, "/ca.crl", false, false},
		{"valid, revoked", revokedSerial, -day, day, "/ca.crl", true, true},
		{"expired, not revoked", goodSerial, -2 * day, -day, "/ca.crl", false, false},
		{"expired, revoked", revokedSerial, -2 * day, -day, "/ca.crl", true, true},
		{"not yet valid, not revoked", goodSerial, day, 2 * day, "/ca.crl", false, false},
		{"valid, CRL unavailable", goodSerial, -day, day, "/missing.crl", false, true},
		{"expired, CRL unavailable", goodSerial, -2 * day, -day, "/missing.crl", false, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			notBefore, notAfter := now.Add(test.notBefore), now.Add(test.notAfter)
			cert := &x509.Certificate{
				SerialNumber:          big.NewInt(test.serial),
				NotBefore:             notBefore,
				NotAfter:              notAfter,
				CRLDistributionPoints: []string{server.URL + test.crlPath},
			}

			assert.Equal(t, test.want, IsTLSRevoked(&Options{Revoked: true}, cert))
			assert.Equal(t, test.wantHardFail, IsTLSRevoked(&Options{Revoked: true, HardFail: true}, cert))
			assert.Equal(t, notBefore, cert.NotBefore, "the caller's certificate must not change")
			assert.Equal(t, notAfter, cert.NotAfter, "the caller's certificate must not change")
		})
	}
}

// A certificate can be valid for an IP address through an IP subject
// alternative name. Those names belong in SubjectAN like any other SAN: a
// response that lists only the DNS names reports a certificate with no names
// at all when the IP is the only thing it covers.
func TestConvertx509toResponseSubjectANIncludesIPAddresses(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ip-san.example.com"},
		DNSNames:     []string{"ip-san.example.com", "*.wild.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("2001:db8::5")},
	}

	response := Convertx509toResponse(&Options{}, "10.0.0.5", cert, false)
	assert.Equal(t, []string{"ip-san.example.com", "*.wild.example.com", "10.0.0.5", "2001:db8::5"}, response.SubjectAN)
	assert.False(t, response.MisMatched)

	// The conversion must not append to the certificate's own slice.
	assert.Equal(t, []string{"ip-san.example.com", "*.wild.example.com"}, cert.DNSNames)
}

// A certificate whose only names are IP addresses still has names.
func TestConvertx509toResponseSubjectANOnlyIPAddresses(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "internal"},
		IPAddresses:  []net.IP{net.ParseIP("192.168.1.10")},
	}

	response := Convertx509toResponse(&Options{}, "192.168.1.10", cert, false)
	assert.Equal(t, []string{"192.168.1.10"}, response.SubjectAN)
}

// IP subject alternative names are not hostnames: the unique domains list
// must not include them.
func TestConvertx509toResponseDomainsSkipIPAddresses(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "ip-san.example.com"},
		DNSNames:     []string{"ip-san.example.com", "*.wild.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("2001:db8::5")},
	}

	response := Convertx509toResponse(&Options{DisplayDns: true}, "10.0.0.5", cert, false)
	assert.ElementsMatch(t, []string{"ip-san.example.com", "wild.example.com"}, response.Domains)
}
