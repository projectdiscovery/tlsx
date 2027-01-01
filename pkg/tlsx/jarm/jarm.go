package jarm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	gojarm "github.com/hdm/jarm-go"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/utils/conn/connpool"
)

const (
	poolCount        = 3
	emptyProbeResult = "|||"
)

// fingerprint probes a single host/port
func HashWithDialer(dialer connpool.Dialer, host string, port int, duration int) (string, error) {
	return HashWithDialerContext(context.Background(), dialer, host, port, duration)
}

// HashWithDialerContext is HashWithDialer bounded by ctx: once ctx is done no
// new probe starts and a probe that is waiting on the server is interrupted.
func HashWithDialerContext(ctx context.Context, dialer connpool.Dialer, host string, port int, duration int) (string, error) {
	return HashWithDialerAndSNIContext(ctx, dialer, host, port, host, duration)
}

// HashWithDialerAndSNIContext is HashWithDialerContext with an explicit TLS
// SNI value sent in each ClientHello probe while dialing host:port. When sni
// is empty, host is used.
func HashWithDialerAndSNIContext(ctx context.Context, dialer connpool.Dialer, host string, port int, sni string, duration int) (string, error) {
	if host == "" {
		return "", errors.New("jarm: empty host")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sni = strings.TrimRight(sni, ".")
	if sni == "" {
		sni = strings.TrimRight(host, ".")
	}
	results := []string{}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	if duration <= 0 {
		duration = 5
	}
	timeout := time.Duration(duration) * time.Second

	// using connection pool as we need multiple probes
	pool, err := connpool.NewOneTimePool(ctx, addr, poolCount)
	if err != nil {
		return "", err
	}
	pool.Dialer = dialer

	defer pool.Close() //nolint
	go func() {
		if err := pool.Run(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			gologger.Error().Msgf("tlsx: jarm: failed to run connection pool: %v", err)
		}
	}() //nolint

	for _, probe := range gojarm.GetProbes(sni, port) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		func() {
			probeCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			conn, err := pool.Acquire(probeCtx)
			if err != nil || conn == nil {
				results = append(results, emptyProbeResult)
				return
			}
			// unblock the write and read below as soon as ctx is done
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			_ = conn.SetWriteDeadline(time.Now().Add(timeout))
			_, err = conn.Write(gojarm.BuildProbe(probe))
			if err != nil {
				results = append(results, emptyProbeResult)
				_ = conn.Close()
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
			buff := readServerHello(conn)
			_ = conn.Close()
			ans, err := gojarm.ParseServerHello(buff, probe)
			if err != nil {
				results = append(results, emptyProbeResult)
				return
			}
			results = append(results, ans)
		}()
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	hash := gojarm.RawHashToFuzzyHash(strings.Join(results, ","))
	return hash, nil
}

// readServerHello reads the TLS Handshake record header and body up to 1484
// bytes so fragmented ServerHello responses are reassembled before parsing and
// truncated reads are never zero-padded.
func readServerHello(conn net.Conn) []byte {
	buff := make([]byte, 1484)
	n, _ := io.ReadFull(conn, buff[:5])
	if n < 5 || buff[0] != 22 {
		return buff[:n]
	}
	want := int(binary.BigEndian.Uint16(buff[3:5]))
	if want > len(buff)-5 {
		want = len(buff) - 5
	}
	if want == 0 {
		return buff[:n]
	}
	m, err := io.ReadFull(conn, buff[5:5+want])
	if m < want || err != nil {
		return buff[:5+m]
	}
	// Return the full 1484-byte buffer once the ServerHello record is complete:
	// jarm-go rejects slices shorter than 85 bytes in ExtractExtensionInfo even
	// when a valid TLS 1.2 ServerHello fits in fewer bytes (e.g. 72 bytes).
	return buff
}
