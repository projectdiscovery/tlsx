package clients

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

// TestGetConnDoesNotMutateOptions guards the *Options shared by every scan
// worker: GetConn used to write its 5s default timeout into it, which races
// between hosts and leaves the caller's options changed.
func TestGetConnDoesNotMutateOptions(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close() //nolint:errcheck
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()
	options := &Options{Fastdialer: dialer}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := GetConn(context.Background(), "127.0.0.1", "127.0.0.1", port, options)
			if err == nil {
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()

	require.Zero(t, options.Timeout, "GetConn must not write the default timeout into shared options")
}

// TestBoundSubjectDNLeavesNoDanglingEscape checks the cut does not stop right
// after the backslash that escapes a comma: the rendered name is display-only,
// so a trailing lone backslash would show up as a broken escape.
func TestBoundSubjectDNLeavesNoDanglingEscape(t *testing.T) {
	name := strings.Repeat("x", 511) + `\,` + strings.Repeat("y", 10)
	kept, total := BoundSubjectDN(name)
	if total != utf8.RuneCountInString(name) {
		t.Fatalf("total %d, want %d", total, utf8.RuneCountInString(name))
	}
	if strings.HasSuffix(kept, `\`) {
		t.Errorf("kept value ends in a dangling escape: %q", kept[len(kept)-8:])
	}
	if !strings.HasPrefix(name, kept) {
		t.Errorf("kept value is not a prefix of the name")
	}
}

func TestIsClientCertRequired(t *testing.T) {
	alert := func(description string) error {
		return fmt.Errorf("handshake: %w", &net.OpError{Op: "remote error", Err: errors.New("tls: " + description)})
	}
	tests := []struct {
		name      string
		err       error
		requested bool
		want      bool
	}{
		{"handshake failure after a certificate request", alert("handshake failure"), true, true},
		{"handshake failure without a certificate request", alert("handshake failure"), false, false},
		{"bad certificate", alert("bad certificate"), false, true},
		{"certificate required", alert("certificate required"), false, true},
		{"other alert after a certificate request", alert("internal error"), true, false},
		{"own error after a certificate request", errors.New("tls: handshake failure"), true, false},
		{"no error", nil, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, IsClientCertRequired(tt.err, tt.requested))
		})
	}
}
