package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func TestStandardWriter_formatStandard(t *testing.T) {
	stdWriter := StandardWriter{}

	t.Run("Empty certificate", func(t *testing.T) {
		out, err := stdWriter.formatStandard(nil)
		require.Nil(t, out)
		require.Error(t, err)
	})

	t.Run("Empty certificate leaf", func(t *testing.T) {
		out, err := stdWriter.formatStandard(&clients.Response{})
		require.Nil(t, out)
		require.Error(t, err)
	})
}

func TestStandardWriter_formatStandardPostQuantum(t *testing.T) {
	response := func(postQuantum *clients.PostQuantum) *clients.Response {
		return &clients.Response{Host: "example.com", Port: "443", ProbeStatus: true, CertificateResponse: &clients.CertificateResponse{}, PostQuantum: postQuantum}
	}
	tests := []struct {
		name        string
		enabled     bool
		postQuantum *clients.PostQuantum
		want        string
	}{
		{"both parts", true, &clients.PostQuantum{KeyExchange: clients.PostQuantumHybrid, Certificate: clients.PostQuantumClassical}, "example.com:443 [kex:hybrid] [cert:classical]"},
		{"unknown part is left out", true, &clients.PostQuantum{Certificate: clients.PostQuantumClassical}, "example.com:443 [cert:classical]"},
		{"nothing classified", true, nil, "example.com:443"},
		{"flag not set", false, &clients.PostQuantum{KeyExchange: clients.PostQuantumHybrid}, "example.com:443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writer, err := New(&clients.Options{NoColor: true, PostQuantum: tt.enabled})
			require.NoError(t, err)
			out, err := writer.(*StandardWriter).formatStandard(response(tt.postQuantum))
			require.NoError(t, err)
			require.Equal(t, tt.want, string(out))
		})
	}
}

func TestStandardWriter_formatStandardPrefixWithProbes(t *testing.T) {
	baseResp := func() *clients.Response {
		return &clients.Response{
			Host:        "example.com",
			Port:        "443",
			ProbeStatus: true,
			Version:     "tls13",
			Cipher:      "TLS_AES_128_GCM_SHA256",
			CertificateResponse: &clients.CertificateResponse{
				SubjectCN:  "example.com",
				SubjectAN:  []string{"a.example.com"},
				SubjectOrg: []string{"Example Org"},
				Expired:    true,
			},
			TlsCiphers: []clients.TlsCiphers{
				{
					Version: "tls13",
					Ciphers: clients.CipherTypes{
						Secure: []string{"TLS_AES_128_GCM_SHA256"},
					},
				},
			},
		}
	}

	tests := []struct {
		name string
		opts *clients.Options
		resp func() *clients.Response
		want string
	}{
		{
			name: "san with tls version and cipher",
			opts: &clients.Options{NoColor: true, SAN: true, TLSVersion: true, Cipher: true},
			resp: baseResp,
			want: "example.com:443 [a.example.com]\nexample.com:443 [TLS13] [TLS_AES_128_GCM_SHA256]",
		},
		{
			name: "cn with subject org and expired",
			opts: &clients.Options{NoColor: true, CN: true, SO: true, Expired: true},
			resp: baseResp,
			want: "example.com:443 [example.com]\nexample.com:443 [Example Org] [expired]",
		},
		{
			name: "san only does not emit trailing bare prefix",
			opts: &clients.Options{NoColor: true, SAN: true},
			resp: baseResp,
			want: "example.com:443 [a.example.com]\n",
		},
		{
			name: "san and cn without a common name",
			opts: &clients.Options{NoColor: true, SAN: true, CN: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.SubjectCN = ""
				return r
			},
			want: "example.com:443 [a.example.com]\n",
		},
		{
			name: "resp only without a common name",
			opts: &clients.Options{NoColor: true, SAN: true, CN: true, RespOnly: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.SubjectCN = ""
				return r
			},
			want: "a.example.com\n",
		},
		{
			name: "cn without a common name",
			opts: &clients.Options{NoColor: true, CN: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.SubjectCN = ""
				return r
			},
			want: "",
		},
		{
			name: "cn with a blank common name",
			opts: &clients.Options{NoColor: true, CN: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.SubjectCN = " "
				return r
			},
			want: "",
		},
		{
			name: "san with empty sans and tls version",
			opts: &clients.Options{NoColor: true, SAN: true, TLSVersion: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.SubjectAN = nil
				return r
			},
			want: "example.com:443 [TLS13]",
		},
		{
			name: "cipher enum with tls version",
			opts: &clients.Options{NoColor: true, TlsCiphersEnum: true, TLSVersion: true},
			resp: baseResp,
			want: "example.com:443 [TLS13]\nexample.com:443 [tls13] [TLS_AES_128_GCM_SHA256]\n",
		},
		{
			name: "cipher enum with groups enum",
			opts: &clients.Options{NoColor: true, TlsCiphersEnum: true, TlsGroupsEnum: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.GroupEnum = []string{"x25519", "secp256r1"}
				return r
			},
			want: "example.com:443 [x25519,secp256r1]\nexample.com:443 [tls13] [TLS_AES_128_GCM_SHA256]\n",
		},
		{
			name: "cipher enum with groups enum and tls version",
			opts: &clients.Options{NoColor: true, TlsCiphersEnum: true, TlsGroupsEnum: true, TLSVersion: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.GroupEnum = []string{"x25519", "secp256r1"}
				return r
			},
			want: "example.com:443 [TLS13]\nexample.com:443 [x25519,secp256r1]\nexample.com:443 [tls13] [TLS_AES_128_GCM_SHA256]\n",
		},
		{
			name: "san with version enum",
			opts: &clients.Options{NoColor: true, SAN: true, TlsVersionsEnum: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.VersionEnum = []string{"tls12", "tls13"}
				return r
			},
			want: "example.com:443 [a.example.com]\nexample.com:443 [tls12,tls13]",
		},
		{
			name: "version enum without san",
			opts: &clients.Options{NoColor: true, TlsVersionsEnum: true},
			resp: func() *clients.Response {
				r := baseResp()
				r.VersionEnum = []string{"tls12", "tls13"}
				return r
			},
			want: "example.com:443 [tls12,tls13]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writer, err := New(tt.opts)
			require.NoError(t, err)
			out, err := writer.(*StandardWriter).formatStandard(tt.resp())
			require.NoError(t, err)
			require.Equal(t, tt.want, string(out))
		})
	}
}

func TestStandardWriterDedupesDomainsAcrossConcurrentWrites(t *testing.T) {
	domains := make([]string, 0, 200)
	for i := 0; i < 200; i++ {
		domains = append(domains, fmt.Sprintf("host%d.example.com", i))
	}

	for name, ctLogs := range map[string]bool{"scan": false, "ct logs": true} {
		t.Run(name, func(t *testing.T) {
			globalDedupe.Clear()
			t.Cleanup(func() { globalDedupe.Clear() })

			outPath := filepath.Join(t.TempDir(), "out.txt")
			writer, err := New(&clients.Options{CTLogs: ctLogs, DisplayDns: true, OutputFile: outPath})
			require.NoError(t, err)

			const workers = 16
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if err := writer.Write(&clients.Response{CertificateResponse: &clients.CertificateResponse{Domains: domains}}); err != nil {
						t.Errorf("write failed: %v", err)
					}
				}()
			}
			close(start)
			wg.Wait()
			require.NoError(t, writer.Close())

			data, err := os.ReadFile(outPath)
			require.NoError(t, err)
			require.ElementsMatch(t, domains, strings.Split(strings.TrimSpace(string(data)), "\n"))
		})
	}
}

// The certificates of a CT log never end, so their hostnames must not be kept
// in the map that a scan uses.
func TestStandardWriterDedupesCTLogDomainsWithFixedSize(t *testing.T) {
	globalDedupe.Clear()
	t.Cleanup(func() { globalDedupe.Clear() })

	outPath := filepath.Join(t.TempDir(), "out.txt")
	writer, err := New(&clients.Options{CTLogs: true, DisplayDns: true, OutputFile: outPath})
	require.NoError(t, err)
	for _, domains := range [][]string{{"example.com", "www.example.com"}, {"example.com", "new.example.com"}} {
		require.NoError(t, writer.Write(&clients.Response{CertificateResponse: &clients.CertificateResponse{Domains: domains}}))
	}
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "example.com\nwww.example.com\nnew.example.com\n", string(data))
	require.True(t, globalDedupe.IsEmpty(), "the hostnames are not kept in the map")
}
