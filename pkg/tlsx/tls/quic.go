package tls

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	"github.com/quic-go/quic-go"
)

// defaultQUICProtocol is offered when no ALPN protocol is configured. QUIC
// refuses a handshake without ALPN, and HTTP/3 is what most endpoints speak.
const defaultQUICProtocol = "h3"

// connectQUIC runs the tls 1.3 handshake inside a QUIC connection (RFC 9001)
// instead of over tcp, and reports it like any other ctls connection.
func (c *Client) connectQUIC(ctx context.Context, hostname, ip, port string, config *tls.Config) (*clients.Response, error) {
	address, err := c.resolveUDPAddr(hostname, ip, port)
	if err != nil {
		return nil, errkit.Wrap(err, "ctls: failed to setup connection")
	}
	if len(config.NextProtos) == 0 {
		config.NextProtos = []string{defaultQUICProtocol}
	}
	socket, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, errkit.Wrap(err, "ctls: failed to setup connection")
	}
	defer func() {
		_ = socket.Close()
	}()

	conn, err := quic.Dial(ctx, socket, address, config, nil)
	if err != nil {
		return nil, errkit.Wrap(err, "ctls: could not do quic handshake")
	}
	defer func() {
		_ = conn.CloseWithError(0, "")
	}()

	state := conn.ConnectionState()
	response, err := c.newResponse(hostname, address.IP.String(), port, config.ServerName, state.TLS)
	if err != nil {
		return nil, err
	}
	response.QUICVersion = state.Version.String()
	return response, nil
}

// resolveUDPAddr picks the target the way clients.GetConn does for tcp, and
// resolves names with the configured resolvers rather than the system ones.
func (c *Client) resolveUDPAddr(hostname, ip, port string) (*net.UDPAddr, error) {
	portNumber, err := strconv.Atoi(port)
	if err != nil {
		return nil, errkit.Newf("invalid port %q", port)
	}
	target := hostname
	if iputil.IsIP(ip) && (c.options.ScanAllIPs || len(c.options.IPVersion) > 0) {
		target = ip
	}
	if target == "" {
		target = ip
	}
	if parsed := net.ParseIP(target); parsed != nil {
		return &net.UDPAddr{IP: parsed, Port: portNumber}, nil
	}
	data, err := c.options.Fastdialer.GetDNSData(target)
	if err != nil {
		return nil, err
	}
	for _, address := range append(data.A, data.AAAA...) {
		if parsed := net.ParseIP(address); parsed != nil {
			return &net.UDPAddr{IP: parsed, Port: portNumber}, nil
		}
	}
	return nil, errkit.Newf("could not resolve %q", target)
}
