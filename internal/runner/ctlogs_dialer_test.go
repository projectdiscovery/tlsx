package runner

import (
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// The runner always builds a scan dialer, and that dialer reads neither
// HTTP_PROXY nor HTTPS_PROXY. Without -proxy the CT log fetches have to keep
// the standard transport, which takes the proxy from the environment; with
// -proxy they have to go through the scan's dialer.
func Test_CTLogsDialContextFollowsProxyFlag(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	runner := &Runner{options: &clients.Options{}, fastDialer: dialer}
	require.Nil(t, runner.ctLogsDialContext(), "without -proxy the CT fetches must not use the scan dialer")

	runner.options.Proxy = "socks5://127.0.0.1:1080"
	require.NotNil(t, runner.ctLogsDialContext(), "with -proxy the CT fetches must use the scan dialer")
}
