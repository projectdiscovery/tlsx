package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	"github.com/quic-go/quic-go"
)

// defaultQUICProtocol is offered when no ALPN protocol is configured. QUIC
// refuses a handshake without ALPN, and HTTP/3 is what most endpoints speak.
const defaultQUICProtocol = "h3"

type quicAttemptResult struct {
	state quic.ConnectionState
	ip    string
	err   error
}

// connectedPacketConn turns the connected udp socket returned by fastdialer
// into the net.PacketConn quic-go expects. It intentionally exposes only
// PacketConn, so quic-go uses basicConn and writes through Write instead of
// WriteMsgUDP, which rejects an address on a connected socket.
type connectedPacketConn struct {
	conn net.Conn
}

func (c *connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.conn.Read(p)
	if err != nil {
		return n, nil, err
	}
	return n, c.conn.RemoteAddr(), nil
}

func (c *connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.conn.Write(p)
}

func (c *connectedPacketConn) Close() error                       { return c.conn.Close() }
func (c *connectedPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *connectedPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *connectedPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *connectedPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

func (c *connectedPacketConn) SetReadBuffer(bytes int) error {
	if conn, ok := c.conn.(*net.UDPConn); ok {
		return conn.SetReadBuffer(bytes)
	}
	return nil
}

func (c *connectedPacketConn) SetWriteBuffer(bytes int) error {
	if conn, ok := c.conn.(*net.UDPConn); ok {
		return conn.SetWriteBuffer(bytes)
	}
	return nil
}

// connectQUIC runs the tls 1.3 handshake inside a QUIC connection (RFC 9001)
// instead of over tcp, and reports it like any other ctls connection.
func (c *Client) connectQUIC(ctx context.Context, hostname, ip, port string, config *tls.Config, sni string) (*clients.Response, error) {
	addresses, dialHost, err := c.resolveQUICAddresses(hostname, ip, port)
	if err != nil {
		return nil, errkit.Wrap(err, "ctls: failed to setup connection")
	}
	if len(config.NextProtos) == 0 {
		config.NextProtos = []string{defaultQUICProtocol}
	}

	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan quicAttemptResult, len(addresses))
	for _, address := range addresses {
		go func(address *net.UDPAddr) {
			state, err := c.handshakeQUICAddress(attemptCtx, dialHost, port, address, config)
			results <- quicAttemptResult{state: state, ip: address.IP.String(), err: err}
		}(address)
	}

	var firstErr error
	for received := 0; received < len(addresses); received++ {
		select {
		case result := <-results:
			if result.err == nil {
				cancel()
				for ; received < len(addresses)-1; received++ {
					<-results
				}
				// built for the winner only: with revocation checks enabled it
				// fetches a CRL or OCSP response
				response, err := c.newResponse(hostname, result.ip, port, config.ServerName, sni, result.state.TLS)
				if err != nil {
					return nil, err
				}
				response.QUICVersion = result.state.Version.String()
				return response, nil
			}
			if firstErr == nil {
				firstErr = result.err
			}
		case <-ctx.Done():
			cancel()
			for ; received < len(addresses); received++ {
				<-results
			}
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			return nil, errkit.Wrap(firstErr, "ctls: could not do quic handshake")
		}
	}
	if firstErr == nil {
		firstErr = errkit.New("no quic handshake succeeded")
	}
	return nil, errkit.Wrap(firstErr, "ctls: could not do quic handshake")
}

func (c *Client) handshakeQUICAddress(ctx context.Context, dialHost, port string, address *net.UDPAddr, config *tls.Config) (quic.ConnectionState, error) {
	socket, err := c.dialQUICSocket(ctx, dialHost, port, address.IP.String())
	if err != nil {
		return quic.ConnectionState{}, err
	}
	defer func() {
		_ = socket.Close()
	}()

	conn, err := quic.Dial(ctx, socket, address, config, &quic.Config{
		HandshakeIdleTimeout: c.quicHandshakeTimeout(ctx),
	})
	if err != nil {
		if isQUICHandshakeTimeout(err, ctx) {
			// a peer that never answered inside the budget is the silent host
			// the tcp path reports as a deadline; without this it would look
			// like a failure that can differ and be paid again per attempt
			return quic.ConnectionState{}, fmt.Errorf("quic handshake did not complete inside the timeout: %w (%v)", os.ErrDeadlineExceeded, err)
		}
		return quic.ConnectionState{}, err
	}
	defer func() {
		_ = conn.CloseWithError(0, "")
	}()
	return conn.ConnectionState(), nil
}

// dialQUICSocket opens the udp socket through the configured fastdialer, so
// its allow/deny policy, port lists and OnValidateTarget hook still apply.
func (c *Client) dialQUICSocket(ctx context.Context, dialHost, port, ip string) (net.PacketConn, error) {
	dialCtx := ctx
	if !iputil.IsIP(dialHost) {
		dialCtx = fastdialer.WithResolveOverride(ctx, dialHost, ip)
	}
	rawConn, err := c.options.Fastdialer.Dial(dialCtx, "udp", net.JoinHostPort(dialHost, port))
	if err != nil {
		return nil, errkit.Wrap(err, "could not dial address")
	}
	if rawConn == nil {
		return nil, errkit.Newf("could not connect to %s", net.JoinHostPort(ip, port))
	}
	return &connectedPacketConn{conn: rawConn}, nil
}

// resolveQUICAddresses picks the target the way clients.GetConn does for tcp,
// and resolves names with the configured resolvers rather than the system ones.
// All returned addresses are candidates for the handshake.
func (c *Client) resolveQUICAddresses(hostname, ip, port string) ([]*net.UDPAddr, string, error) {
	portNumber, err := strconv.Atoi(port)
	if err != nil {
		return nil, "", errkit.Newf("invalid port %q", port)
	}
	dialHost := hostname
	if iputil.IsIP(ip) && (c.options.ScanAllIPs || len(c.options.IPVersion) > 0) {
		dialHost = ip
	}
	if dialHost == "" {
		dialHost = ip
	}
	if dialHost == "" {
		return nil, "", errkit.Newf("could not resolve %q", hostname)
	}
	if parsed := net.ParseIP(dialHost); parsed != nil {
		return []*net.UDPAddr{{IP: parsed, Port: portNumber}}, dialHost, nil
	}
	data, err := c.options.Fastdialer.GetDNSData(dialHost)
	if err != nil {
		return nil, "", err
	}
	var addresses []*net.UDPAddr
	seen := make(map[string]struct{})
	for _, records := range [][]string{data.A, data.AAAA} {
		for _, record := range records {
			parsed := net.ParseIP(record)
			if parsed == nil {
				continue
			}
			key := parsed.String()
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			addresses = append(addresses, &net.UDPAddr{IP: parsed, Port: portNumber})
		}
	}
	if len(addresses) == 0 {
		return nil, "", errkit.Newf("could not resolve %q", dialHost)
	}
	return addresses, dialHost, nil
}

// isQUICHandshakeTimeout reports whether the handshake ended because the peer
// did not answer inside the budget. quic-go reports that with its own timeout
// errors, which are net.Error timeouts but wrap no deadline sentinel, so the
// retry rule has to be told about them here.
func isQUICHandshakeTimeout(err error, ctx context.Context) bool {
	// errors.As matches the concrete type in the chain. errors.Is with a fresh
	// &quic.IdleTimeoutError{} would compare pointers to two zero-size values,
	// which the language leaves undetermined: it works today only because both
	// land on the same address.
	var idleTimeout *quic.IdleTimeoutError
	var handshakeTimeout *quic.HandshakeTimeoutError
	if errors.As(err, &idleTimeout) || errors.As(err, &handshakeTimeout) {
		return true
	}
	return ctx.Err() != nil && errors.Is(err, ctx.Err())
}

// quicHandshakeTimeout mirrors the connection timeout so quic-go does not
// abort at its five second default when a longer timeout is configured.
func (c *Client) quicHandshakeTimeout(ctx context.Context) time.Duration {
	timeout := time.Duration(c.options.Timeout) * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		timeout = time.Until(deadline)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return timeout
}
