package ztls_test

import (
	ctls "crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
)

// Scan workers share one *clients.Options. EnumerateCiphers must apply its
// timeout and concurrency defaults to local values, never to the shared struct
// (run with -race).
func TestEnumerateCiphersDoesNotMutateOptions(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	server.TLS = &ctls.Config{
		MinVersion:   ctls.VersionTLS12,
		MaxVersion:   ctls.VersionTLS12,
		CipherSuites: []uint16{ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
	server.StartTLS()
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port := parsedURL.Hostname(), parsedURL.Port()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	opts := &clients.Options{Fastdialer: dialer}
	client, err := ztls.New(opts)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = client.EnumerateCiphers(host, host, port, clients.ConnectOptions{
				VersionTLS: "tls12",
				EnumMode:   clients.Cipher,
			})
		}()
	}
	wg.Wait()

	if opts.Timeout != 0 || opts.CipherConcurrency != 0 {
		t.Fatalf("shared options were modified: Timeout=%d CipherConcurrency=%d", opts.Timeout, opts.CipherConcurrency)
	}
}
