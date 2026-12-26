// Package starttls upgrades a plaintext connection to the point where the
// server expects a TLS ClientHello, for protocols that negotiate TLS in-band.
package starttls

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Protocol is an application protocol that upgrades to TLS in-band
type Protocol string

const (
	SMTP     Protocol = "smtp"
	IMAP     Protocol = "imap"
	POP3     Protocol = "pop3"
	FTP      Protocol = "ftp"
	LDAP     Protocol = "ldap"
	Postgres Protocol = "postgres"
)

// Protocols lists the supported protocols
var Protocols = []Protocol{SMTP, IMAP, POP3, FTP, LDAP, Postgres}

const (
	// EnumConcurrency is the default cipher enumeration concurrency with
	// starttls: mail servers commonly tarpit or ban clients that open many
	// short-lived connections.
	EnumConcurrency = 3

	defaultTimeout = 10 * time.Second
	// the limits below bound what a hostile or broken server can make us read
	maxLineSize        = 4096
	maxReplyLines      = 128
	maxLDAPMessageSize = 4096
	maxQuotedReply     = 80
)

var negotiators = map[Protocol]func(net.Conn) error{
	SMTP:     negotiateSMTP,
	IMAP:     negotiateIMAP,
	POP3:     negotiatePOP3,
	FTP:      negotiateFTP,
	LDAP:     negotiateLDAP,
	Postgres: negotiatePostgres,
}

// Parse returns the protocol named by value
func Parse(value string) (Protocol, error) {
	protocol := Protocol(strings.ToLower(strings.TrimSpace(value)))
	if _, ok := negotiators[protocol]; !ok {
		return "", fmt.Errorf("starttls: unsupported protocol %q (supported: %s)", value, Names())
	}
	return protocol, nil
}

// Names returns the supported protocol names as a comma separated list
func Names() string {
	names := make([]string, 0, len(Protocols))
	for _, protocol := range Protocols {
		names = append(names, string(protocol))
	}
	return strings.Join(names, ", ")
}

// Upgrade runs the plaintext exchange of protocol on conn. On success the
// next bytes written to conn must be a TLS ClientHello.
func Upgrade(ctx context.Context, conn net.Conn, protocol Protocol) error {
	negotiate, ok := negotiators[protocol]
	if !ok {
		return fmt.Errorf("starttls: unsupported protocol %q (supported: %s)", protocol, Names())
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	err := negotiate(conn)
	if !stop() {
		return fmt.Errorf("starttls: %s: %w", protocol, context.Cause(ctx))
	}
	if err != nil {
		return fmt.Errorf("starttls: %s: %w", protocol, err)
	}
	return conn.SetDeadline(time.Time{})
}

// ContextDialer opens connections. *fastdialer.Dialer satisfies it, and it
// has the same method set as connpool.Dialer.
type ContextDialer interface {
	Dial(ctx context.Context, network, address string) (net.Conn, error)
}

// Dialer dials with the wrapped dialer and upgrades every connection
type Dialer struct {
	Dialer   ContextDialer
	Protocol Protocol
	// Timeout bounds the upgrade when positive, on top of any ctx deadline
	Timeout time.Duration
}

// Dial returns a connection that is ready for a TLS handshake
func (d *Dialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.Dialer.Dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, fmt.Errorf("starttls: could not connect to %s", address)
	}
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}
	if err := Upgrade(ctx, conn, d.Protocol); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// lineConn speaks the CRLF line protocols (smtp, imap, pop3, ftp)
type lineConn struct {
	reader *bufio.Reader
	writer io.Writer
}

func newLineConn(conn net.Conn) *lineConn {
	return &lineConn{reader: bufio.NewReaderSize(conn, maxLineSize), writer: conn}
}

func (c *lineConn) send(command string) error {
	_, err := c.writer.Write([]byte(command + "\r\n"))
	return err
}

func (c *lineConn) readLine() (string, error) {
	line, err := c.reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", fmt.Errorf("reply line exceeds %d bytes", maxLineSize)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// readReply reads one smtp or ftp reply and returns its first line. A reply
// spans several lines when a 3-digit code is followed by '-', and ends at
// "<code> " or a bare "<code>".
func (c *lineConn) readReply() (string, error) {
	first, err := c.readLine()
	if err != nil {
		return "", err
	}
	if len(first) < 4 || first[3] != '-' || !isReplyCode(first[:3]) {
		return first, nil
	}
	code := first[:3]
	for range maxReplyLines {
		line, err := c.readLine()
		if err != nil {
			return "", err
		}
		if line == code || strings.HasPrefix(line, code+" ") {
			return first, nil
		}
	}
	return "", fmt.Errorf("reply exceeds %d lines", maxReplyLines)
}

func isReplyCode(s string) bool {
	return len(s) == 3 &&
		s[0] >= '0' && s[0] <= '9' &&
		s[1] >= '0' && s[1] <= '9' &&
		s[2] >= '0' && s[2] <= '9'
}

func hasReplyCode(line, code string) bool {
	return strings.HasPrefix(line, code) &&
		(len(line) == len(code) || line[len(code)] == ' ' || line[len(code)] == '-')
}

func (c *lineConn) expectCode(code string) error {
	first, err := c.readReply()
	if err != nil {
		return err
	}
	if !hasReplyCode(first, code) {
		return unexpectedReply(first)
	}
	return nil
}

func (c *lineConn) expectPrefix(prefix string) error {
	line, err := c.readLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, prefix) {
		return unexpectedReply(line)
	}
	return nil
}

func hasPrefixFold(line, prefix string) bool {
	return len(line) >= len(prefix) && strings.EqualFold(line[:len(prefix)], prefix)
}

// done fails when the server sent more than the upgrade reply. Those bytes
// would be read as plaintext and lost to the TLS layer, and a server that
// pipelines data across the upgrade is open to command injection.
func (c *lineConn) done() error {
	if c.reader.Buffered() > 0 {
		return errors.New("unexpected data after the upgrade reply")
	}
	return nil
}

func unexpectedReply(line string) error {
	if len(line) > maxQuotedReply {
		line = line[:maxQuotedReply]
	}
	return fmt.Errorf("unexpected reply %q", line)
}

func negotiateSMTP(conn net.Conn) error {
	c := newLineConn(conn)
	if err := c.expectCode("220"); err != nil {
		return err
	}
	if err := c.send("EHLO " + ehloDomain); err != nil {
		return err
	}
	if err := c.expectCode("250"); err != nil {
		return err
	}
	if err := c.send("STARTTLS"); err != nil {
		return err
	}
	if err := c.expectCode("220"); err != nil {
		return err
	}
	return c.done()
}

// ehloDomain is a fixed address literal (RFC 5321 4.1.3). tlsx has no
// hostname to offer, servers that require a fully-qualified name or a literal
// refuse "localhost", and the real local address would tell every scanned
// server where the scan runs from.
const ehloDomain = "[127.0.0.1]"

// IMAP status tokens are case-insensitive (RFC 3501 section 9); the tag is
// echoed as sent.
func negotiateIMAP(conn net.Conn) error {
	const tag = "a001"
	c := newLineConn(conn)
	greeting, err := c.readLine()
	if err != nil {
		return err
	}
	if !hasPrefixFold(greeting, "* OK") {
		return unexpectedReply(greeting)
	}
	if err := c.send(tag + " STARTTLS"); err != nil {
		return err
	}
	// untagged responses may precede the tagged completion
	for range maxReplyLines {
		line, err := c.readLine()
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, tag+" ") {
			continue
		}
		if !hasPrefixFold(line, tag+" OK") {
			return unexpectedReply(line)
		}
		return c.done()
	}
	return fmt.Errorf("reply exceeds %d lines", maxReplyLines)
}

func negotiatePOP3(conn net.Conn) error {
	c := newLineConn(conn)
	if err := c.expectPrefix("+OK"); err != nil {
		return err
	}
	if err := c.send("STLS"); err != nil {
		return err
	}
	if err := c.expectPrefix("+OK"); err != nil {
		return err
	}
	return c.done()
}

func negotiateFTP(conn net.Conn) error {
	c := newLineConn(conn)
	greeting, err := c.readReply()
	// a busy server announces a delay with 120 before the 220 greeting (RFC 959 5.4)
	if err == nil && hasReplyCode(greeting, "120") {
		greeting, err = c.readReply()
	}
	if err != nil {
		return err
	}
	if !hasReplyCode(greeting, "220") {
		return unexpectedReply(greeting)
	}
	if err := c.send("AUTH TLS"); err != nil {
		return err
	}
	if err := c.expectCode("234"); err != nil {
		return err
	}
	return c.done()
}

const (
	berSequence   = 0x30
	berInteger    = 0x02
	berEnumerated = 0x0a
	// [APPLICATION 24] ExtendedResponse
	ldapExtendedResponse = 0x78
)

// ldapStartTLSRequest is the fixed LDAPMessage (id 1) carrying an
// ExtendedRequest for the StartTLS OID 1.3.6.1.4.1.1466.20037 (RFC 4511 4.14)
var ldapStartTLSRequest = append([]byte{
	berSequence, 0x1d,
	berInteger, 0x01, 0x01,
	0x77, 0x18,
	0x80, 0x16,
}, "1.3.6.1.4.1.1466.20037"...)

func negotiateLDAP(conn net.Conn) error {
	if _, err := conn.Write(ldapStartTLSRequest); err != nil {
		return err
	}
	message, err := readBER(conn, berSequence)
	if err != nil {
		return err
	}
	body := bytes.NewReader(message)
	if _, err := readBER(body, berInteger); err != nil {
		return err
	}
	response, err := readBER(body, ldapExtendedResponse)
	if err != nil {
		return err
	}
	resultCode, err := readBER(bytes.NewReader(response), berEnumerated)
	if err != nil {
		return err
	}
	if len(resultCode) != 1 || resultCode[0] != 0 {
		return fmt.Errorf("server refused starttls with result code %v", resultCode)
	}
	return nil
}

// readBER reads one BER element with the given tag and returns its content
func readBER(reader io.Reader, tag byte) ([]byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	if header[0] != tag {
		return nil, fmt.Errorf("unexpected ber tag 0x%02x, want 0x%02x", header[0], tag)
	}
	// int64 keeps a four byte length positive on 32-bit builds
	length := int64(header[1])
	if length&0x80 != 0 {
		size := length & 0x7f
		// Active Directory encodes every length in four bytes (0x84)
		if size == 0 || size > 4 {
			return nil, errors.New("unsupported ber length")
		}
		long := make([]byte, size)
		if _, err := io.ReadFull(reader, long); err != nil {
			return nil, err
		}
		length = 0
		for _, b := range long {
			length = length<<8 | int64(b)
		}
	}
	if length > maxLDAPMessageSize {
		return nil, fmt.Errorf("ldap message exceeds %d bytes", maxLDAPMessageSize)
	}
	content := make([]byte, length)
	if _, err := io.ReadFull(reader, content); err != nil {
		return nil, err
	}
	return content, nil
}

// postgresSSLRequest is the length-prefixed SSLRequest message (code 80877103)
var postgresSSLRequest = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

func negotiatePostgres(conn net.Conn) error {
	if _, err := conn.Write(postgresSSLRequest); err != nil {
		return err
	}
	reply := make([]byte, 1)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	switch reply[0] {
	case 'S':
		return nil
	case 'N':
		return errors.New("server does not support tls")
	default:
		return fmt.Errorf("unexpected reply 0x%02x", reply[0])
	}
}
