package tls

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// otherTimeout is a net.Error timeout that is not one of quic-go's, so a check
// based on timeout-ness alone would classify it as a silent peer.
type otherTimeout struct{}

func (otherTimeout) Error() string   { return "timeout" }
func (otherTimeout) Timeout() bool   { return true }
func (otherTimeout) Temporary() bool { return true }

// quic-go reports a peer that never answered with its own timeout errors, which
// carry no deadline sentinel: the retry rule has to recognise them or it pays
// the handshake timeout once per attempt.
func TestIsQUICHandshakeTimeout(t *testing.T) {
	ctx := context.Background()
	require.True(t, isQUICHandshakeTimeout(&quic.IdleTimeoutError{}, ctx), "an idle timeout is a silent peer")
	require.True(t, isQUICHandshakeTimeout(fmt.Errorf("handshake: %w", &quic.HandshakeTimeoutError{}), ctx), "a handshake timeout is a silent peer")
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	require.True(t, isQUICHandshakeTimeout(fmt.Errorf("handshake: %w", expired.Err()), expired), "a caller that stopped waiting is not retried")
	require.False(t, isQUICHandshakeTimeout(errors.New("connection refused"), ctx), "a refused connection can differ on the next attempt")
	require.False(t, isQUICHandshakeTimeout(otherTimeout{}, ctx), "a timeout that is not a quic timeout is not classified as one")
	require.True(t, isQUICHandshakeTimeout(errors.Join(errors.New("handshake"), &quic.IdleTimeoutError{}), ctx), "the type is found in a joined error too")
}
