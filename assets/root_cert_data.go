package assets

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/projectdiscovery/gologger"
)

//go:embed root-certs.pem
var rootCertDataBin string

// RootCerts contains root certificates, parsed from rootCertDataBin
var RootCerts []*x509.Certificate

func init() {
	var err error
	RootCerts, err = ParseCertificates([]byte(rootCertDataBin))
	if err != nil {
		gologger.Error().Label("rootcert").Msgf("failed to parse root certs: %v", err)
	}
}

// ParseCertificates parses certificates from data
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	var parsedCerts []*x509.Certificate
	var errs []error
	expectedCertBlocks := countCertPEMHeaders(data)
	decodedCertBlocks := 0
	for rest := data; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			decodedCertBlocks++
			cert, errx := x509.ParseCertificate(block.Bytes)
			if errx != nil {
				errs = append(errs, fmt.Errorf("could not parse certificate: %w", errx))
				continue
			}
			parsedCerts = append(parsedCerts, cert)
		}
	}
	if decodedCertBlocks < expectedCertBlocks {
		errs = append(errs, fmt.Errorf("could not decode %d PEM certificate block(s)", expectedCertBlocks-decodedCertBlocks))
	}
	return parsedCerts, errors.Join(errs...)
}

func countCertPEMHeaders(data []byte) int {
	count := 0
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		if bytes.Equal(bytes.TrimRight(line, " \t\r"), []byte("-----BEGIN CERTIFICATE-----")) {
			count++
		}
	}
	return count
}

// IsRootCert checks if cert is root certificate
func IsRootCert(cert *x509.Certificate) bool {
	for _, c := range RootCerts {
		if c.Equal(cert) {
			return true
		}
	}
	return false
}
