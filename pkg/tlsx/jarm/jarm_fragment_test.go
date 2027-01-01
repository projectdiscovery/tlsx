package jarm

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	gojarm "github.com/hdm/jarm-go"
)

type plainDialer struct{}

func (plainDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, network, address)
}

func buildTestServerHello() []byte {
	exts := []byte{
		0x00, 0x17, 0x00, 0x00, // extended_master_secret
		0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
	}
	bodyLen := 2 + 32 + 1 + 2 + 1 + 2 + len(exts)
	hsLen := bodyLen
	recLen := 4 + hsLen
	pkt := make([]byte, 5+recLen)
	pkt[0] = 22 // Handshake
	pkt[1] = 0x03
	pkt[2] = 0x03
	binary.BigEndian.PutUint16(pkt[3:5], uint16(recLen))
	pkt[5] = 2 // ServerHello
	pkt[6] = byte(hsLen >> 16)
	pkt[7] = byte(hsLen >> 8)
	pkt[8] = byte(hsLen)
	pkt[9] = 0x03 // TLS 1.2
	pkt[10] = 0x03
	pkt[44] = 0xc0 // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	pkt[45] = 0x2f
	pkt[46] = 0x00
	binary.BigEndian.PutUint16(pkt[47:49], uint16(len(exts)))
	copy(pkt[49:], exts)
	return pkt
}

func runFragmentedJarm(t *testing.T, chunks [][]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 2048)
				_, _ = c.Read(buf)
				for i, ch := range chunks {
					if i > 0 {
						time.Sleep(15 * time.Millisecond)
					}
					if _, err := c.Write(ch); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	got, err := HashWithDialerContext(context.Background(), plainDialer{}, "127.0.0.1", addr.Port, 2)
	if err != nil {
		t.Fatalf("HashWithDialerContext: %v", err)
	}
	return got
}

func TestHashWithDialerContext_FragmentedServerHello(t *testing.T) {
	sh := buildTestServerHello()
	want := runFragmentedJarm(t, [][]byte{sh})
	if want == gojarm.ZeroHash {
		t.Fatalf("test setup failed: expected non-zero reference JARM hash")
	}

	gotHeaderSplit := runFragmentedJarm(t, [][]byte{sh[:5], sh[5:44], sh[44:]})
	if gotHeaderSplit != want {
		t.Fatalf("header-split JARM mismatch: got %q, want %q", gotHeaderSplit, want)
	}

	gotCipherSplit := runFragmentedJarm(t, [][]byte{sh[:45], sh[45:]})
	if gotCipherSplit != want {
		t.Fatalf("cipher-split JARM mismatch: got %q, want %q", gotCipherSplit, want)
	}
}
