package ztls_test

import (
	"net"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
)

func TestJa3EarlyClientCertAlertNoPanic(t *testing.T) {
	cases := []struct {
		name      string
		alertCode byte
	}{
		{name: "certificate_required", alertCode: 116},
		{name: "bad_certificate", alertCode: 42},
	}

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	client, err := ztls.New(&clients.Options{
		Fastdialer: dialer,
		Timeout:    5,
		Ja3:        true,
	})
	require.NoError(t, err)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)

			done := make(chan struct{})
			t.Cleanup(func() {
				_ = ln.Close()
				<-done
			})
			go func() {
				defer close(done)
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close() //nolint:errcheck

				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				// TLS 1.2 fatal alert record
				_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, tc.alertCode})
			}()

			host, port, err := net.SplitHostPort(ln.Addr().String())
			require.NoError(t, err)

			resp, err := client.ConnectWithOptions(host, host, port, clients.ConnectOptions{})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Empty(t, resp.Ja3Hash)
			require.NotNil(t, resp.ClientCertRequired)
			require.True(t, *resp.ClientCertRequired)
		})
	}
}
