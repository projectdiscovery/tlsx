package output

import (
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
