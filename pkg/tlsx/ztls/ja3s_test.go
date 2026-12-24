package ztls_test

import (
	"crypto/md5"
	ctls "crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
)

func expectedJA3S(version, cipher uint16, extensions []uint16) string {
	parts := make([]string, 0, len(extensions))
	for _, ext := range extensions {
		if (ext>>8) == (ext&0xFF) && (ext&0x0F) == 0x0A {
			continue
		}
		parts = append(parts, strconv.FormatUint(uint64(ext), 10))
	}
	raw := fmt.Sprintf("%d,%d,%s", version, cipher, strings.Join(parts, "-"))
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func TestJa3sHashEndToEnd(t *testing.T) {
	cases := []struct {
		name           string
		tlsVersion     uint16
		versionOpt     string
		wantVersionStr string
		wantExtIDs     []uint16
		forbidExtIDs   []uint16
	}{
		{
			name:           "tls12_with_alpn",
			tlsVersion:     ctls.VersionTLS12,
			versionOpt:     "tls12",
			wantVersionStr: "tls12",
			wantExtIDs:     []uint16{16, 65281}, // alpn, renegotiation_info
		},
		{
			name:           "tls13_with_alpn",
			tlsVersion:     ctls.VersionTLS13,
			versionOpt:     "tls13",
			wantVersionStr: "tls13",
			wantExtIDs:     []uint16{43, 51}, // supported_versions, key_share
			forbidExtIDs:   []uint16{16},     // ALPN is in EncryptedExtensions, not ServerHello
		},
	}

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprint(w, "OK")
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &ctls.Config{
				MinVersion: tc.tlsVersion,
				MaxVersion: tc.tlsVersion,
				NextProtos: []string{"h2", "http/1.1"},
			}
			server.StartTLS()
			defer server.Close()

			u, err := url.Parse(server.URL)
			require.NoError(t, err)

			client, err := ztls.New(&clients.Options{
				Fastdialer:  dialer,
				Timeout:     5,
				ALPN:        []string{"h2", "http/1.1"},
				Ja3s:        true,
				ServerHello: true,
			})
			require.NoError(t, err)

			host := u.Hostname()
			resp, err := client.ConnectWithOptions(host, host, u.Port(), clients.ConnectOptions{
				VersionTLS: tc.versionOpt,
			})
			require.NoError(t, err)
			require.Equal(t, tc.wantVersionStr, resp.Version)
			require.Equal(t, "h2", resp.ALPN)
			require.NotNil(t, resp.ServerHello)
			require.NotEmpty(t, resp.ServerHello.ExtensionIdentifiers)

			for _, extID := range tc.wantExtIDs {
				require.Truef(t, slices.Contains(resp.ServerHello.ExtensionIdentifiers, extID),
					"expected extension %d in ServerHello.ExtensionIdentifiers %v", extID, resp.ServerHello.ExtensionIdentifiers)
			}
			for _, extID := range tc.forbidExtIDs {
				require.Falsef(t, slices.Contains(resp.ServerHello.ExtensionIdentifiers, extID),
					"did not expect extension %d in ServerHello.ExtensionIdentifiers %v", extID, resp.ServerHello.ExtensionIdentifiers)
			}

			want := expectedJA3S(
				uint16(resp.ServerHello.Version),
				uint16(resp.ServerHello.CipherSuite),
				resp.ServerHello.ExtensionIdentifiers,
			)
			require.Equal(t, want, resp.Ja3sHash)
		})
	}
}
