package output

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
)

func TestFormatStandardBracketsIPv6Host(t *testing.T) {
	w := StandardWriter{options: &clients.Options{}}
	tests := []struct {
		host, port, wantPrefix string
	}{
		{"2001:db8::1", "443", "[2001:db8::1]:443"},
		{"::1", "8443", "[::1]:8443"},
		{"[2001:db8::1]", "443", "[2001:db8::1]:443"},
		{"example.com", "443", "example.com:443"},
		{"192.0.2.1", "443", "192.0.2.1:443"},
	}
	for _, tt := range tests {
		resp := &clients.Response{Host: tt.host, Port: tt.port, ProbeStatus: true, CertificateResponse: &clients.CertificateResponse{}}
		out, err := w.formatStandard(resp)
		if err != nil {
			t.Fatalf("host %q: unexpected error: %s", tt.host, err)
		}
		if got := string(out); !strings.HasPrefix(got, tt.wantPrefix) {
			t.Errorf("host %q port %q: got %q, want prefix %q", tt.host, tt.port, got, tt.wantPrefix)
		}
	}
}
