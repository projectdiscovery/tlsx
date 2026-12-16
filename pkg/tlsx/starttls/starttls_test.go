package starttls_test

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/internal/starttlstest"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/starttls"
	"github.com/stretchr/testify/require"
)

type netDialer struct{}

func (netDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, address)
}

func TestDialerUpgradesToTLS(t *testing.T) {
	for _, protocol := range starttls.Protocols {
		t.Run(string(protocol), func(t *testing.T) {
			address := starttlstest.NewServer(t, string(protocol))
			dialer := &starttls.Dialer{Dialer: netDialer{}, Protocol: protocol, Timeout: 5 * time.Second}

			conn, err := dialer.Dial(context.Background(), "tcp", address)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()

			tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
			require.NoError(t, tlsConn.Handshake())
			require.Equal(t, starttlstest.CommonName, tlsConn.ConnectionState().PeerCertificates[0].Subject.CommonName)
		})
	}
}

func TestUpgradeRejects(t *testing.T) {
	longLine := strings.Repeat("a", 8192)
	tests := []struct {
		name     string
		protocol starttls.Protocol
		// replies are written one per command read, the first before any read
		replies []string
		want    string
	}{
		{"smtp without starttls", starttls.SMTP, []string{"220 hi\r\n", "250 hi\r\n", "502 not implemented\r\n"}, `unexpected reply "502 not implemented"`},
		{"smtp rejecting greeting", starttls.SMTP, []string{"554 go away\r\n"}, `unexpected reply "554 go away"`},
		{"smtp data after the upgrade reply", starttls.SMTP, []string{"220 hi\r\n", "250 hi\r\n", "220 go\r\n250 injected\r\n"}, "unexpected data after the upgrade reply"},
		{"smtp overlong line", starttls.SMTP, []string{"220 " + longLine + "\r\n"}, "reply line exceeds"},
		{"smtp endless reply", starttls.SMTP, []string{"220 hi\r\n", strings.Repeat("250-more\r\n", 500)}, "reply exceeds"},
		{"smtp escape sequences are quoted", starttls.SMTP, []string{"\x1b[31mred\r\n"}, `\x1b[31mred`},
		{"imap refusing", starttls.IMAP, []string{"* OK hi\r\n", "a001 BAD unknown command\r\n"}, `unexpected reply "a001 BAD unknown command"`},
		{"imap preauth greeting", starttls.IMAP, []string{"* PREAUTH hi\r\n"}, "unexpected reply"},
		{"pop3 refusing", starttls.POP3, []string{"+OK hi\r\n", "-ERR no tls\r\n"}, `unexpected reply "-ERR no tls"`},
		{"ftp refusing", starttls.FTP, []string{"220 hi\r\n", "500 unknown command\r\n"}, `unexpected reply "500 unknown command"`},
		{"ldap protocol error", starttls.LDAP, []string{"", "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00"}, "server refused starttls with result code [2]"},
		{"ldap oversized message", starttls.LDAP, []string{"", "\x30\x82\xff\xff"}, "ldap message exceeds"},
		{"ldap not ldap", starttls.LDAP, []string{"", "HTTP/1.1 400 Bad Request\r\n"}, "unexpected ber tag"},
		{"postgres without tls", starttls.Postgres, []string{"", "N"}, "server does not support tls"},
		{"postgres error reply", starttls.Postgres, []string{"", "E"}, "unexpected reply 0x45"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			address := starttlstest.Serve(t, func(conn net.Conn) {
				buffer := make([]byte, 512)
				for i, reply := range tc.replies {
					if i > 0 {
						if _, err := conn.Read(buffer); err != nil {
							return
						}
					}
					if _, err := conn.Write([]byte(reply)); err != nil {
						return
					}
				}
				// hold the connection so the client fails on content, not on EOF
				_, _ = conn.Read(buffer)
			})
			conn, err := net.Dial("tcp", address)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = starttls.Upgrade(ctx, conn, tc.protocol)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "starttls: "+string(tc.protocol))
		})
	}
}

func TestUpgradeHonoursDeadline(t *testing.T) {
	address := starttlstest.Serve(t, func(conn net.Conn) {
		_, _ = conn.Read(make([]byte, 1))
	})
	conn, err := net.Dial("tcp", address)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = starttls.Upgrade(ctx, conn, starttls.SMTP)
	require.Error(t, err)
	require.Less(t, time.Since(start), 3*time.Second)
}

func TestUpgradeHonoursCancellation(t *testing.T) {
	address := starttlstest.Serve(t, func(conn net.Conn) {
		_, _ = conn.Read(make([]byte, 1))
	})
	conn, err := net.Dial("tcp", address)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	err = starttls.Upgrade(ctx, conn, starttls.IMAP)
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), 3*time.Second)
}

func TestParse(t *testing.T) {
	protocol, err := starttls.Parse(" SMTP ")
	require.NoError(t, err)
	require.Equal(t, starttls.SMTP, protocol)

	_, err = starttls.Parse("xmpp")
	require.ErrorContains(t, err, "smtp, imap, pop3, ftp, ldap, postgres")
}
