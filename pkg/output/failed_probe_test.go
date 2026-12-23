package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func TestWriteFailedProbe(t *testing.T) {
	tests := []struct {
		name string
		opts clients.Options
		want string
	}{
		{"probe status", clients.Options{}, "example.com:443 [failed]\n"},
		{"other probes are left out", clients.Options{SAN: true, CN: true, TLSVersion: true, Cipher: true}, "example.com:443 [failed]\n"},
		{"server name", clients.Options{ServerName: goflags.StringSlice{"sni.example.com"}}, "example.com:443 [failed] [sni.example.com]\n"},
		{"dns prints names only", clients.Options{DisplayDns: true}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.ProbeStatus = true
			tt.opts.OutputFile = filepath.Join(t.TempDir(), "out.txt")
			writer, err := New(&tt.opts)
			require.NoError(t, err)

			// what tlsx.ConnectWithOptions returns for a failed connection
			err = writer.Write(&clients.Response{Host: "example.com", Port: "443", Error: "connection refused", ServerName: "sni.example.com"})
			require.NoError(t, err)
			require.NoError(t, writer.Close())

			got, err := os.ReadFile(tt.opts.OutputFile)
			require.NoError(t, err)
			require.Equal(t, tt.want, string(got))
		})
	}
}
