package starttls_test

import (
	"bufio"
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

// upgradeAgainst runs Upgrade against a server that writes one reply per
// command read, the first before any read, and passes each command to seen.
func upgradeAgainst(t *testing.T, protocol starttls.Protocol, replies []string, seen func(command string)) error {
	t.Helper()
	address := starttlstest.Serve(t, func(conn net.Conn) {
		buffer := make([]byte, 512)
		for i, reply := range replies {
			if i > 0 {
				n, err := conn.Read(buffer)
				if err != nil {
					return
				}
				if seen != nil {
					seen(string(buffer[:n]))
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
	t.Cleanup(func() { _ = conn.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return starttls.Upgrade(ctx, conn, protocol)
}

func TestUpgradeAccepts(t *testing.T) {
	tests := []struct {
		name     string
		protocol starttls.Protocol
		replies  []string
	}{
		// RFC 3501 section 9: status tokens are case-insensitive
		{"imap lowercase status", starttls.IMAP, []string{"* ok hi\r\n", "a001 ok begin tls\r\n"}},
		// RFC 5321 section 4.2: multiline replies and bare 3-digit codes
		{"smtp multiline replies", starttls.SMTP, []string{"220-mail.example.com\r\n220 ok\r\n", "250-mail.example.com\r\n250 ok\r\n", "220 go\r\n"}},
		{"smtp bare reply codes", starttls.SMTP, []string{"220\r\n", "250\r\n", "220\r\n"}},
		// RFC 959 section 5.4: 120 may precede the 220 greeting
		{"ftp delayed greeting", starttls.FTP, []string{"120-busy\r\n120 ready in 1 minute\r\n220 ready\r\n", "234 go\r\n"}},
		{"ftp multiline delayed greeting", starttls.FTP, []string{"120-busy\r\n120 wait\r\n220-welcome\r\n220 ready\r\n", "234 go\r\n"}},
		{"ftp bare reply codes", starttls.FTP, []string{"220\r\n", "234\r\n"}},
		// Active Directory encodes every length in four bytes
		{"ldap four byte lengths", starttls.LDAP, []string{"", "\x30\x84\x00\x00\x00\x10\x02\x01\x01\x78\x84\x00\x00\x00\x07\x0a\x01\x00\x04\x00\x04\x00"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, upgradeAgainst(t, tc.protocol, tc.replies, nil))
		})
	}
}

// localAddrConn reports a chosen local address, standing in for a scanner
// that reaches its targets from a private network.
type localAddrConn struct {
	net.Conn
	local net.Addr
}

func (c localAddrConn) LocalAddr() net.Addr { return c.local }

// EHLO must not tell every scanned server which address the scan came from.
// Servers that require a fully-qualified name or an address literal refuse
// "localhost", so the fixed name is a literal.
func TestSMTPIdentifiesWithFixedAddressLiteral(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	commands := make(chan string, 2)
	go func() {
		defer func() { _ = server.Close() }()
		reader := bufio.NewReader(server)
		for _, reply := range []string{"220 hi\r\n", "250 hi\r\n", "220 go\r\n"} {
			if _, err := server.Write([]byte(reply)); err != nil {
				return
			}
			command, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			commands <- command
		}
	}()
	conn := localAddrConn{Conn: client, local: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 50000}}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, starttls.Upgrade(ctx, conn, starttls.SMTP))
	require.Equal(t, "EHLO [127.0.0.1]\r\n", <-commands)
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
		{"smtp four digit greeting code", starttls.SMTP, []string{"2200 not-an-smtp-code\r\n"}, `unexpected reply "2200 not-an-smtp-code"`},
		{"smtp four digit ehlo code", starttls.SMTP, []string{"220 hi\r\n", "2500 not-ehlo\r\n"}, `unexpected reply "2500 not-ehlo"`},
		{"smtp four digit starttls code", starttls.SMTP, []string{"220 hi\r\n", "250 hi\r\n", "2200 not-ready\r\n"}, `unexpected reply "2200 not-ready"`},
		{"imap refusing", starttls.IMAP, []string{"* OK hi\r\n", "a001 BAD unknown command\r\n"}, `unexpected reply "a001 BAD unknown command"`},
		{"imap preauth greeting", starttls.IMAP, []string{"* PREAUTH hi\r\n"}, "unexpected reply"},
		{"pop3 refusing", starttls.POP3, []string{"+OK hi\r\n", "-ERR no tls\r\n"}, `unexpected reply "-ERR no tls"`},
		{"ftp refusing", starttls.FTP, []string{"220 hi\r\n", "500 unknown command\r\n"}, `unexpected reply "500 unknown command"`},
		{"ftp four digit delay code", starttls.FTP, []string{"1200 not-a-delay\r\n"}, `unexpected reply "1200 not-a-delay"`},
		{"ftp four digit greeting code", starttls.FTP, []string{"2200 not-ftp\r\n"}, `unexpected reply "2200 not-ftp"`},
		{"ftp four digit auth code", starttls.FTP, []string{"220 hi\r\n", "2340 not-auth\r\n"}, `unexpected reply "2340 not-auth"`},
		{"ldap protocol error", starttls.LDAP, []string{"", "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00"}, "server refused starttls with result code [2]"},
		{"ldap oversized message", starttls.LDAP, []string{"", "\x30\x82\xff\xff"}, "ldap message exceeds"},
		{"ldap oversized four byte length", starttls.LDAP, []string{"", "\x30\x84\xff\xff\xff\xff"}, "ldap message exceeds"},
		{"ldap five byte length", starttls.LDAP, []string{"", "\x30\x85\x00\x00\x00\x00\x0c"}, "unsupported ber length"},
		{"ldap not ldap", starttls.LDAP, []string{"", "HTTP/1.1 400 Bad Request\r\n"}, "unexpected ber tag"},
		{"postgres without tls", starttls.Postgres, []string{"", "N"}, "server does not support tls"},
		{"postgres error reply", starttls.Postgres, []string{"", "E"}, "unexpected reply 0x45"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := upgradeAgainst(t, tc.protocol, tc.replies, nil)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "starttls: "+string(tc.protocol))
		})
	}
}

func TestUpgradeRejectsMalformedBannerImmediately(t *testing.T) {
	tests := []struct {
		name     string
		protocol starttls.Protocol
		banner   string
		want     string
	}{
		{"smtp ssh banner", starttls.SMTP, "SSH-2.0-OpenSSH_9.6p1\r\n", `unexpected reply "SSH-2.0-OpenSSH_9.6p1"`},
		{"ftp ssh banner", starttls.FTP, "SSH-2.0-OpenSSH_9.6p1\r\n", `unexpected reply "SSH-2.0-OpenSSH_9.6p1"`},
		{"smtp four digit greeting", starttls.SMTP, "2200 not-an-smtp-code\r\n", `unexpected reply "2200 not-an-smtp-code"`},
		{"ftp four digit delay", starttls.FTP, "1200 not-a-delay\r\n", `unexpected reply "1200 not-a-delay"`},
		{"ftp four digit greeting", starttls.FTP, "2200 not-ftp\r\n", `unexpected reply "2200 not-ftp"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			address := starttlstest.Serve(t, func(conn net.Conn) {
				if _, err := conn.Write([]byte(tc.banner)); err != nil {
					return
				}
				// hold the connection open without sending another line
				_, _ = conn.Read(make([]byte, 1))
			})
			conn, err := net.Dial("tcp", address)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			start := time.Now()
			err = starttls.Upgrade(ctx, conn, tc.protocol)
			elapsed := time.Since(start)

			require.Error(t, err)
			require.NotErrorIs(t, err, context.DeadlineExceeded)
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "starttls: "+string(tc.protocol))
			require.Less(t, elapsed, time.Second)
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
