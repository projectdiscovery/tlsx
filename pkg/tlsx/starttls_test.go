package tlsx_test

import (
	"net"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/internal/starttlstest"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/starttls"
	"github.com/stretchr/testify/require"
)

func newStartTLSService(t *testing.T, options *clients.Options) *tlsx.Service {
	t.Helper()
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)
	options.Fastdialer = dialer
	options.Retries = 1
	options.Timeout = 5
	service, err := tlsx.New(options)
	require.NoError(t, err)
	return service
}

func TestConnectStartTLS(t *testing.T) {
	for _, mode := range []string{"ctls", "ztls", "auto"} {
		for _, protocol := range starttls.Protocols {
			t.Run(mode+"/"+string(protocol), func(t *testing.T) {
				host, port, err := net.SplitHostPort(starttlstest.NewServer(t, string(protocol)))
				require.NoError(t, err)
				service := newStartTLSService(t, &clients.Options{ScanMode: mode, StartTLS: string(protocol)})

				resp, err := service.Connect(host, host, port)
				require.NoError(t, err)
				require.Equal(t, string(protocol), resp.StartTLS)
				require.Equal(t, starttlstest.CommonName, resp.SubjectCN)
			})
		}
	}
}

// A starttls port speaks plaintext first, so a bare handshake against it must
// fail: this is what proves the upgrade ran in the test above.
func TestConnectWithoutStartTLSFails(t *testing.T) {
	host, port, err := net.SplitHostPort(starttlstest.NewServer(t, "smtp"))
	require.NoError(t, err)
	service := newStartTLSService(t, &clients.Options{ScanMode: "ctls"})

	_, err = service.Connect(host, host, port)
	require.Error(t, err)
}

func TestStartTLSEnumeration(t *testing.T) {
	host, port, err := net.SplitHostPort(starttlstest.NewServer(t, "imap"))
	require.NoError(t, err)
	service := newStartTLSService(t, &clients.Options{
		ScanMode:          "ctls",
		StartTLS:          "imap",
		Jarm:              true,
		TlsVersionsEnum:   true,
		TlsCiphersEnum:    true,
		TLsCipherLevel:    []string{"all"},
		CipherConcurrency: starttls.EnumConcurrency,
	})

	resp, err := service.Connect(host, host, port)
	require.NoError(t, err)
	require.Contains(t, resp.VersionEnum, "tls12")
	require.Contains(t, resp.VersionEnum, "tls13")
	// tls13 suites cannot be pinned by the client, so only tls12 lists any
	enumerated := 0
	for _, version := range resp.TlsCiphers {
		ciphers := version.Ciphers
		enumerated += len(ciphers.Secure) + len(ciphers.Weak) + len(ciphers.Insecure) + len(ciphers.Unknown)
	}
	require.NotZero(t, enumerated)
	// an all-zero hash means no probe got a ServerHello through the upgrade
	require.NotEmpty(t, resp.JarmHash)
	require.NotEqual(t, "00000000000000000000000000000000000000000000000000000000000000", resp.JarmHash)
}

func TestConnectStartTLSOpenSSL(t *testing.T) {
	if !openssl.IsAvailable() {
		t.Skip("openssl is not available")
	}
	host, port, err := net.SplitHostPort(starttlstest.NewServer(t, "smtp"))
	require.NoError(t, err)
	service := newStartTLSService(t, &clients.Options{ScanMode: "openssl", StartTLS: "smtp"})

	resp, err := service.Connect(host, host, port)
	require.NoError(t, err)
	require.Equal(t, "smtp", resp.StartTLS)
	require.Equal(t, starttlstest.CommonName, resp.SubjectCN)
}

// Library callers skip the runner, so New has to hand the dialer the same
// normalized value and refuse an unknown one before any target is dialed.
func TestNewNormalizesStartTLS(t *testing.T) {
	options := &clients.Options{StartTLS: " SMTP "}
	_, err := tlsx.New(options)
	require.NoError(t, err)
	require.Equal(t, string(starttls.SMTP), options.StartTLS)

	_, err = tlsx.New(&clients.Options{StartTLS: "ldaps"})
	require.ErrorContains(t, err, "unsupported protocol")
}

// The runner normalizes the protocol once before it starts its workers, so
// concurrent calls to New on the shared options must only read the field.
func TestNewConcurrentNormalizedStartTLS(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)
	options := &clients.Options{ScanMode: "ctls", StartTLS: "smtp", Fastdialer: dialer}

	start := make(chan struct{})
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			<-start
			_, err := tlsx.New(options)
			errs <- err
		}()
	}
	close(start)
	for i := 0; i < 8; i++ {
		require.NoError(t, <-errs)
	}
	require.Equal(t, string(starttls.SMTP), options.StartTLS)
}
