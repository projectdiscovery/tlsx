package tlsx_test

import (
	ctls "crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	iputil "github.com/projectdiscovery/utils/ip"
)

func TestResolvedIP(t *testing.T) {
	allmodes := []string{"openssl", "ctls", "ztls", "auto"}
	targethostname := "scanme.sh"
	targets, err := getDNSdata(targethostname)
	if err != nil {
		t.Fatalf("failed to get dns data: %v", err)
	}

	for _, mode := range allmodes {
		client, err := tlsx.New(&clients.Options{
			ScanMode: mode,
			Retries:  3,
			Timeout:  3,
		})
		if errors.Is(err, openssl.ErrNotAvailable) {
			t.Logf("openssl not available skipping..")
			continue
		}
		if err != nil {
			t.Fatalf("failed to create new client for %v mode: %v", mode, err)
		}
		for _, target := range targets {
			resp, err := client.ConnectWithOptions(targethostname, target, "443", clients.ConnectOptions{})
			if err != nil {
				if iputil.IsIPv6(target) {
					t.Logf("ipv6 potentially not supported skipping..")
					continue
				}
				t.Fatalf("%v: failed to get response from tlsx client: %v", mode, err)
			}
			if !iputil.IsIP(resp.IP) {
				t.Fatalf("%v: expected ip address for %v but got %v for mode %v", mode, target, resp.IP, mode)
			}
		}
	}

}

func getDNSdata(hostname string) ([]string, error) {
	targets := []string{}
	fd, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		return targets, err
	}
	dnsData, err := fd.GetDNSData(hostname)
	if err != nil {
		return targets, err
	}
	targets = append(targets, hostname)
	targets = append(targets, dnsData.A...)
	targets = append(targets, dnsData.AAAA...)

	return targets, nil
}

// TestTLSGroupsScanMode ensures tls groups are only accepted with the ctls
// scan mode (or the empty default, which resolves to ctls).
func TestTLSGroupsScanMode(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	for _, mode := range []string{"ztls", "openssl", "auto"} {
		_, err := tlsx.New(&clients.Options{ScanMode: mode, TLSGroups: []string{"X25519"}, Fastdialer: dialer})
		if err == nil {
			t.Errorf("expected tls-groups to be rejected with scan mode %v", mode)
		}
	}
	for _, mode := range []string{"ctls", ""} {
		if _, err := tlsx.New(&clients.Options{ScanMode: mode, TLSGroups: []string{"X25519"}, Fastdialer: dialer}); err != nil {
			t.Errorf("expected tls-groups to be accepted with scan mode %q, got %v", mode, err)
		}
	}
}

// TestNewScanMode ensures New accepts only the documented scan modes, so a
// typo or the wrong case fails instead of silently running ctls.
func TestNewScanMode(t *testing.T) {
	t.Parallel()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	// Cleanup, not defer: the parallel subtests run after this function returns.
	t.Cleanup(dialer.Close)

	// The empty mode keeps its historical ctls default without mutating the
	// shared options, so concurrent New calls only read the field.
	valid := []string{"", "ctls", "ztls", "openssl", "auto"}
	for _, mode := range valid {
		t.Run(strconv.Quote(mode), func(t *testing.T) {
			t.Parallel()

			opts := &clients.Options{ScanMode: mode, Fastdialer: dialer}

			_, err := tlsx.New(opts)
			if errors.Is(err, openssl.ErrNotAvailable) {
				t.Skip("openssl not available")
			}

			if err != nil {
				t.Fatalf("New() error = %v, want nil", err)
			}

			if opts.ScanMode != mode {
				t.Errorf("ScanMode after New() = %q, want it unchanged", opts.ScanMode)
			}
		})
	}

	for _, mode := range []string{"ZTLS", "Auto", "typo", " ctls"} {
		t.Run(strconv.Quote(mode), func(t *testing.T) {
			t.Parallel()

			opts := &clients.Options{ScanMode: mode, Fastdialer: dialer}

			_, err := tlsx.New(opts)
			if err == nil {
				t.Error("New() error = nil, want unsupported scan mode error")
			}

			if opts.ScanMode != mode {
				t.Errorf("ScanMode after New() = %q, want it unchanged", opts.ScanMode)
			}
		})
	}
}

// TestGroupEnumScanMode ensures group enumeration is refused by the engines
// that cannot restrict the groups they offer, instead of returning nothing.
func TestGroupEnumScanMode(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	for _, mode := range []string{"ztls", "openssl"} {
		if _, err := tlsx.New(&clients.Options{ScanMode: mode, TlsGroupsEnum: true, Fastdialer: dialer}); err == nil {
			t.Errorf("expected error for group enum with scan mode %q", mode)
		}
	}
	for _, mode := range []string{"", "ctls", "auto"} {
		if _, err := tlsx.New(&clients.Options{ScanMode: mode, TlsGroupsEnum: true, Fastdialer: dialer}); err != nil {
			t.Errorf("unexpected error for group enum with scan mode %q: %v", mode, err)
		}
	}
}

// TestConnectGroupEnum ensures the service fills Response.GroupEnum only when
// group enumeration is requested.
func TestConnectGroupEnum(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = &ctls.Config{CurvePreferences: []ctls.CurveID{ctls.X25519, ctls.CurveP256}}
	server.StartTLS()
	defer server.Close()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Hostname()

	for _, mode := range []string{"ctls", "auto"} {
		for _, enum := range []bool{true, false} {
			t.Run(mode+"/enum="+strconv.FormatBool(enum), func(t *testing.T) {
				client, err := tlsx.New(&clients.Options{ScanMode: mode, TlsGroupsEnum: enum, Retries: 1, Timeout: 5, Fastdialer: dialer})
				if err != nil {
					t.Fatal(err)
				}
				resp, err := client.ConnectWithOptions(host, host, u.Port(), clients.ConnectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				var want []string
				if enum {
					want = []string{"X25519", "CurveP256"}
				}
				if !slices.Equal(resp.GroupEnum, want) {
					t.Errorf("expected group enum %v, got %v", want, resp.GroupEnum)
				}
			})
		}
	}
}

func TestALPNRejectsOpenSSLAndAutoFallback(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()

	t.Run("openssl scan mode rejects ALPN", func(t *testing.T) {
		if !openssl.IsAvailable() {
			t.Skip("openssl binary not available")
		}
		service, err := tlsx.New(&clients.Options{
			ScanMode:   "openssl",
			ALPN:       []string{"h2"},
			Fastdialer: dialer,
		})
		if err == nil {
			t.Fatalf("expected error for openssl scan mode with ALPN, got service %+v", service)
		}
		if !errors.Is(err, openssl.ErrALPNNotSupported) {
			t.Fatalf("expected ErrALPNNotSupported, got %v", err)
		}
	})

	t.Run("auto mode does not fall back to openssl on ALPN mismatch", func(t *testing.T) {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		server.TLS = &ctls.Config{NextProtos: []string{"http/1.1"}}
		server.StartTLS()
		defer server.Close()

		u, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		host := u.Hostname()

		service, err := tlsx.New(&clients.Options{
			ScanMode:    "auto",
			ALPN:        []string{"h2"},
			ProbeStatus: true,
			Retries:     1,
			Timeout:     5,
			Fastdialer:  dialer,
		})
		if err != nil {
			t.Fatalf("unexpected tlsx.New error: %v", err)
		}

		resp, err := service.ConnectWithOptions(host, host, u.Port(), clients.ConnectOptions{})
		if err == nil {
			t.Fatalf("expected handshake error on ALPN mismatch, got response with tls_connection=%q probe_status=%v alpn=%q", resp.TLSConnection, resp.ProbeStatus, resp.ALPN)
		}
		if resp == nil || resp.ProbeStatus {
			t.Fatalf("expected failed probe response with ProbeStatus=false, got %+v", resp)
		}
	})

	t.Run("auto mode negotiates supported ALPN", func(t *testing.T) {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		server.TLS = &ctls.Config{NextProtos: []string{"h2", "http/1.1"}}
		server.StartTLS()
		defer server.Close()

		u, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		host := u.Hostname()

		service, err := tlsx.New(&clients.Options{
			ScanMode:    "auto",
			ALPN:        []string{"h2"},
			ProbeStatus: true,
			Retries:     1,
			Timeout:     5,
			Fastdialer:  dialer,
		})
		if err != nil {
			t.Fatalf("unexpected tlsx.New error: %v", err)
		}

		resp, err := service.ConnectWithOptions(host, host, u.Port(), clients.ConnectOptions{})
		if err != nil {
			t.Fatalf("unexpected connect error: %v", err)
		}
		if !resp.ProbeStatus || resp.ALPN != "h2" {
			t.Fatalf("expected ProbeStatus=true and ALPN=h2, got ProbeStatus=%v ALPN=%q", resp.ProbeStatus, resp.ALPN)
		}
	})
}
