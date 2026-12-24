// Package starttlstest provides in-process servers that speak the plaintext
// part of a starttls protocol and then complete a TLS handshake.
package starttlstest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// CommonName is the subject and only dns name of the server certificate
const CommonName = "starttls.test"

// NewServer starts a server for protocol on a loopback port and returns its
// address. It stops when the test ends.
func NewServer(t testing.TB, protocol string) string {
	t.Helper()
	preamble, ok := preambles[protocol]
	if !ok {
		t.Fatalf("starttlstest: no server for protocol %q", protocol)
	}
	config := &tls.Config{Certificates: []tls.Certificate{newCertificate(t)}}
	return Serve(t, func(conn net.Conn) {
		if err := preamble(conn); err != nil {
			return
		}
		tlsConn := tls.Server(conn, config)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, tlsConn)
	})
}

// Serve starts a loopback server that runs handler on every connection and
// returns its address. It stops when the test ends.
func Serve(t testing.TB, handler func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("starttlstest: listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				handler(conn)
			}()
		}
	}()
	return listener.Addr().String()
}

var preambles = map[string]func(net.Conn) error{
	"smtp": func(conn net.Conn) error {
		return converse(conn, "220 fake ESMTP\r\n",
			"EHLO", "250-fake\r\n250-STARTTLS\r\n250 SIZE 1000\r\n",
			"STARTTLS", "220 ready for tls\r\n")
	},
	"imap": func(conn net.Conn) error {
		return converse(conn, "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n",
			"a001 STARTTLS", "* 1 EXISTS\r\na001 OK begin tls\r\n")
	},
	"pop3": func(conn net.Conn) error {
		return converse(conn, "+OK ready\r\n", "STLS", "+OK begin tls\r\n")
	},
	"ftp": func(conn net.Conn) error {
		return converse(conn, "220-welcome\r\n to the fake server\r\n220 ready\r\n",
			"AUTH TLS", "234 begin tls\r\n")
	},
	"ldap": func(conn net.Conn) error {
		request := make([]byte, 31)
		if _, err := io.ReadFull(conn, request); err != nil {
			return err
		}
		if !strings.HasSuffix(string(request), "1.3.6.1.4.1.1466.20037") {
			return fmt.Errorf("not a starttls extended request")
		}
		// LDAPMessage{id 1, ExtendedResponse{success, "", ""}}
		_, err := conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
		return err
	},
	"postgres": func(conn net.Conn) error {
		request := make([]byte, 8)
		if _, err := io.ReadFull(conn, request); err != nil {
			return err
		}
		if string(request) != "\x00\x00\x00\x08\x04\xd2\x16\x2f" {
			return fmt.Errorf("not an ssl request")
		}
		_, err := conn.Write([]byte{'S'})
		return err
	},
}

// converse writes greeting, then for each (command prefix, reply) pair waits
// for a line starting with the prefix and writes the reply.
func converse(conn net.Conn, greeting string, exchanges ...string) error {
	if _, err := conn.Write([]byte(greeting)); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	for i := 0; i+1 < len(exchanges); i += 2 {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, exchanges[i]) {
			return fmt.Errorf("unexpected command %q", line)
		}
		if _, err := conn.Write([]byte(exchanges[i+1])); err != nil {
			return err
		}
	}
	return nil
}

func newCertificate(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("starttlstest: generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: CommonName},
		DNSNames:     []string{CommonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("starttlstest: create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
