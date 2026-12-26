package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/assets"
)

// references:
// - https://ccadb.my.salesforce-sites.com/mozilla/CACertificatesInFirefoxReport
// - https://curl.se/docs/caextract.html
var rootCertURL = "https://curl.se/ca/cacert.pem"

// minExpectedRootCerts guards against overwriting root-certs.pem with an empty
// or truncated upstream response.
const minExpectedRootCerts = 50

func main() {
	var rootCertFile string
	flag.StringVar(&rootCertFile, "out-root-certs", "../../assets/root-certs.pem", "File to root certs data (PEM format)")
	flag.Parse()

	count, err := updateRootCerts(rootCertURL, rootCertFile)
	if err != nil {
		gologger.Fatal().Msg(err.Error())
	}
	gologger.Print().Msgf("updated root-certs.pem, total root certs : %v\n", count)
}

func updateRootCerts(url, rootCertFile string) (int, error) {
	rootCertData, err := fetchRootCerts(url)
	if err != nil {
		return 0, err
	}
	parsedRootCerts, err := assets.ParseCertificates(rootCertData)
	if err != nil {
		return 0, fmt.Errorf("failed to parse root certs: %w", err)
	}
	if len(parsedRootCerts) < minExpectedRootCerts {
		return 0, fmt.Errorf("refusing to write root certs: got %d certs (want >= %d)", len(parsedRootCerts), minExpectedRootCerts)
	}
	if err = os.WriteFile(rootCertFile, rootCertData, 0644); err != nil {
		return 0, err
	}
	return len(parsedRootCerts), nil
}

func fetchRootCerts(url string) ([]byte, error) {
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("could not fetch root certs: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			gologger.Warning().Msgf("Failed to close response body: %v", err)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status code error: %d %s", resp.StatusCode, resp.Status)
	}
	certs, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("could not read root certs: %w", err)
	}
	return certs, nil
}
