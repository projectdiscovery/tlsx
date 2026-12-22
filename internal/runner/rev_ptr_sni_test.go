package runner

import (
	"crypto/tls"
	"net"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

func Test_ReversePtrSNI(t *testing.T) {
	// local DNS server answering every PTR question with the same name
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	dnsServer := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		if req.Question[0].Qtype == dns.TypePTR {
			resp.Answer = append(resp.Answer, &dns.PTR{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET},
				Ptr: "ptr.example.test.",
			})
		}
		_ = w.WriteMsg(resp)
	})}
	go func() { _ = dnsServer.ActivateAndServe() }()
	defer func() { _ = dnsServer.Shutdown() }()

	var mu sync.Mutex
	var received string
	server := httptest.NewUnstartedServer(nil)
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		received = hello.ServerName
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()

	tests := []struct {
		name       string
		serverName []string
		expected   string
	}{
		{name: "ptr name is used for ip input", expected: "ptr.example.test"},
		{name: "explicit sni takes precedence", serverName: []string{"sni.example.test"}, expected: "sni.example.test"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner, err := New(&clients.Options{
				Inputs:             []string{server.Listener.Addr().String()},
				ServerName:         test.serverName,
				ReversePtrSNI:      true,
				Resolvers:          []string{packetConn.LocalAddr().String()},
				ScanMode:           "ctls",
				Retries:            1,
				Timeout:            5,
				Silent:             true,
				DisableUpdateCheck: true,
			})
			require.NoError(t, err)
			require.NoError(t, runner.Execute())
			require.NoError(t, runner.Close())

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, test.expected, received)
		})
	}
}
