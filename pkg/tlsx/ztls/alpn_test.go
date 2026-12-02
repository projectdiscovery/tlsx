package ztls_test

import (
	ctls "crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
)

func TestALPN(t *testing.T) {
	cases := []struct {
		name   string
		server []string
		client []string
		want   string
	}{
		{"h2 selected", []string{"h2", "http/1.1"}, []string{"h2", "http/1.1"}, "h2"},
		{"client order does not override server support", []string{"http/1.1"}, []string{"h2", "http/1.1"}, "http/1.1"},
		{"none offered", []string{"h2"}, nil, ""},
	}
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			server.TLS = &ctls.Config{NextProtos: tc.server}
			server.StartTLS()
			defer server.Close()
			u, _ := url.Parse(server.URL)

			client, err := ztls.New(&clients.Options{Fastdialer: dialer, ALPN: tc.client, Timeout: 5})
			if err != nil {
				t.Fatal(err)
			}
			host := u.Hostname()
			resp, err := client.ConnectWithOptions(host, host, u.Port(), clients.ConnectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if resp.ALPN != tc.want {
				t.Errorf("expected alpn %q, got %q", tc.want, resp.ALPN)
			}
		})
	}
}

func TestALPNNoOverlapRejected(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = &ctls.Config{NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client, err := ztls.New(&clients.Options{Fastdialer: dialer, ALPN: []string{"acme-tls/1"}, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ConnectWithOptions(u.Hostname(), u.Hostname(), u.Port(), clients.ConnectOptions{}); err == nil {
		t.Fatal("expected handshake failure for unsupported alpn")
	}
}
