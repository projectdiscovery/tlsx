package ztls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	z_asn1 "github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
)

func signatureTestTBS(t *testing.T, ai pkix.AlgorithmIdentifier) []byte {
	t.Helper()
	raw, err := asn1.Marshal(struct {
		Version            int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber       *big.Int
		SignatureAlgorithm pkix.AlgorithmIdentifier
	}{Version: 2, SerialNumber: big.NewInt(1), SignatureAlgorithm: ai})
	if err != nil {
		t.Fatalf("marshal tbs: %v", err)
	}
	return raw
}

func pssAI(t *testing.T, hashParams asn1.RawValue, salt int) pkix.AlgorithmIdentifier {
	t.Helper()
	hash := pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: hashParams}
	inner, err := asn1.Marshal(hash)
	if err != nil {
		t.Fatalf("marshal pss hash: %v", err)
	}
	params := pssParameters{
		Hash:         hash,
		MGF:          pkix.AlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: inner}},
		SaltLength:   salt,
		TrailerField: 1,
	}
	raw, err := asn1.Marshal(params)
	if err != nil {
		t.Fatalf("marshal pss params: %v", err)
	}
	return pkix.AlgorithmIdentifier{Algorithm: oidRSAPSS, Parameters: asn1.RawValue{FullBytes: raw}}
}

func TestSignatureAlgorithmName(t *testing.T) {
	tests := []struct {
		name string
		cert *x509.Certificate
		want string
	}{
		{
			name: "known algorithm",
			cert: &x509.Certificate{SignatureAlgorithm: x509.SHA256WithRSA},
			want: "SHA256-RSA",
		},
		{
			name: "ML-DSA-44",
			cert: &x509.Certificate{SignatureAlgorithm: x509.MLDSA44Sig},
			want: "ML-DSA-44",
		},
		{
			name: "ML-DSA-65",
			cert: &x509.Certificate{SignatureAlgorithm: x509.MLDSA65Sig},
			want: "ML-DSA-65",
		},
		{
			name: "ML-DSA-87",
			cert: &x509.Certificate{SignatureAlgorithm: x509.MLDSA87Sig},
			want: "ML-DSA-87",
		},
		{
			name: "unknown algorithm uses OID",
			cert: &x509.Certificate{
				SignatureAlgorithm:    x509.UnknownSignatureAlgorithm,
				SignatureAlgorithmOID: z_asn1.ObjectIdentifier{1, 3, 101, 113},
			},
			want: "1.3.101.113",
		},
		{
			name: "unknown algorithm without OID",
			cert: &x509.Certificate{SignatureAlgorithm: x509.UnknownSignatureAlgorithm},
			want: "unknown",
		},
		{
			name: "MD2 uses OID like standard library",
			cert: &x509.Certificate{
				SignatureAlgorithm:    x509.MD2WithRSA,
				SignatureAlgorithmOID: z_asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 2},
				RawTBSCertificate:     signatureTestTBS(t, pkix.AlgorithmIdentifier{Algorithm: oidMD2WithRSA}),
			},
			want: oidMD2WithRSA.String(),
		},
		{
			name: "RSA-PSS absent hash params",
			cert: &x509.Certificate{
				SignatureAlgorithm:    x509.UnknownSignatureAlgorithm,
				SignatureAlgorithmOID: z_asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10},
				RawTBSCertificate:     signatureTestTBS(t, pssAI(t, asn1.RawValue{}, 32)),
			},
			want: "SHA256-RSAPSS",
		},
		{
			name: "RSA-PSS NULL hash params",
			cert: &x509.Certificate{
				SignatureAlgorithm:    x509.UnknownSignatureAlgorithm,
				SignatureAlgorithmOID: z_asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10},
				RawTBSCertificate:     signatureTestTBS(t, pssAI(t, asn1.RawValue{FullBytes: asn1.NullBytes}, 32)),
			},
			want: "SHA256-RSAPSS",
		},
		{
			name: "RSA-PSS invalid salt length",
			cert: &x509.Certificate{
				SignatureAlgorithm:    x509.UnknownSignatureAlgorithm,
				SignatureAlgorithmOID: z_asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10},
				RawTBSCertificate:     signatureTestTBS(t, pssAI(t, asn1.RawValue{}, 31)),
			},
			want: "1.2.840.113549.1.1.10",
		},
		{
			name: "parameterized Ed25519 uses OID",
			cert: &x509.Certificate{
				SignatureAlgorithm: x509.Ed25519Sig,
				RawTBSCertificate: signatureTestTBS(t, pkix.AlgorithmIdentifier{
					Algorithm:  oidEd25519,
					Parameters: asn1.RawValue{FullBytes: asn1.NullBytes},
				}),
			},
			want: "1.3.101.112",
		},
		{
			name: "bare Ed25519",
			cert: &x509.Certificate{
				SignatureAlgorithm: x509.Ed25519Sig,
				RawTBSCertificate:  signatureTestTBS(t, pkix.AlgorithmIdentifier{Algorithm: oidEd25519}),
			},
			want: "Ed25519",
		},
		{
			name: "parameterized ML-DSA-44 uses OID",
			cert: &x509.Certificate{
				SignatureAlgorithm: x509.MLDSA44Sig,
				RawTBSCertificate: signatureTestTBS(t, pkix.AlgorithmIdentifier{
					Algorithm:  oidMLDSA44,
					Parameters: asn1.RawValue{FullBytes: asn1.NullBytes},
				}),
			},
			want: "2.16.840.1.101.3.4.3.17",
		},
		{
			name: "bare ML-DSA-44",
			cert: &x509.Certificate{
				SignatureAlgorithm: x509.MLDSA44Sig,
				RawTBSCertificate:  signatureTestTBS(t, pkix.AlgorithmIdentifier{Algorithm: oidMLDSA44}),
			},
			want: "ML-DSA-44",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := signatureAlgorithmName(test.cert); got != test.want {
				t.Fatalf("expected %q, got %q", test.want, got)
			}
		})
	}
}

func TestSignatureAlgorithmNameMatchesStandardLibrary(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		alg    stdx509.SignatureAlgorithm
		keyGen func() (crypto.Signer, error)
	}{
		{name: "RSA", alg: stdx509.SHA256WithRSA, keyGen: func() (crypto.Signer, error) { return rsaKey, nil }},
		{name: "RSA-PSS", alg: stdx509.SHA256WithRSAPSS, keyGen: func() (crypto.Signer, error) { return rsaKey, nil }},
		{name: "ECDSA", alg: stdx509.ECDSAWithSHA256, keyGen: func() (crypto.Signer, error) { return ecdsaKey, nil }},
		{name: "Ed25519", alg: stdx509.PureEd25519, keyGen: func() (crypto.Signer, error) { return ed25519Key, nil }},
		{name: "ML-DSA-44", alg: stdx509.MLDSA44, keyGen: func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA44()) }},
		{name: "ML-DSA-65", alg: stdx509.MLDSA65, keyGen: func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) }},
		{name: "ML-DSA-87", alg: stdx509.MLDSA87, keyGen: func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, err := test.keyGen()
			if err != nil {
				t.Skipf("key generation unavailable: %s", err)
			}
			now := time.Now()
			template := &stdx509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "example.com"},
				DNSNames:              []string{"example.com"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(time.Hour),
				KeyUsage:              stdx509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
				SignatureAlgorithm:    test.alg,
			}
			der, err := stdx509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			stdCert, err := stdx509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			zCert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			stdName := clients.SignatureAlgorithmName(stdCert)
			if got := signatureAlgorithmName(zCert); got != stdName {
				t.Fatalf("ztls name %q differs from crypto/x509 name %q", got, stdName)
			}
		})
	}
}

func BenchmarkConvertCertificateToResponse(b *testing.B) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	template := &stdx509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example.com"},
		DNSNames:              []string{"example.com"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              stdx509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    stdx509.SHA256WithRSA,
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		b.Fatal(err)
	}
	options := &clients.Options{Cert: true}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if response := ConvertCertificateToResponse(options, "example.com", cert); response == nil {
			b.Fatal("nil certificate response")
		}
	}
}

func TestConvertCertificateToResponseAlgorithms(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &stdx509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ztls.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	response := ConvertCertificateToResponse(&clients.Options{}, "ztls.test", cert)
	require.NotNil(t, response)
	require.Equal(t, "ECDSA", response.PublicKeyAlgorithm)
	require.Equal(t, 256, response.PublicKeyBits)
	require.Equal(t, "ECDSA-SHA256", response.SignatureAlgorithm)
}
