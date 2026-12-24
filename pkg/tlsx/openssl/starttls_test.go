package openssl

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestArgsStartTLS(t *testing.T) {
	args, err := (&Options{Address: "mail.example.com:25", StartTLS: "smtp"}).Args()
	require.NoError(t, err)
	require.Equal(t, []string{"-starttls", "smtp"}, args[len(args)-2:])

	args, err = (&Options{Address: "example.com:443"}).Args()
	require.NoError(t, err)
	require.NotContains(t, args, "-starttls")
}

func TestRejectsStartTLS(t *testing.T) {
	require.True(t, rejectsStartTLS("s_client: Value must be one of:\n\tsmtp\n\tpop3\n"))
	require.True(t, rejectsStartTLS("usage: s_client [-4 | -6] [-alpn protocols]"))
	require.False(t, rejectsStartTLS("connect: Connection refused\nconnect:errno=61"))
	require.False(t, rejectsStartTLS(""))
}
