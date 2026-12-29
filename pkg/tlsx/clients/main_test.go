package clients

import (
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// proxyEnvNames are the variables net/http reads for its environment proxy.
var proxyEnvNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"}

// net/http reads the proxy environment once per process, so a test that
// clears it with t.Setenv is too late once any earlier test made a request.
// Clear it before the first test runs.
func TestMain(m *testing.M) {
	for _, name := range proxyEnvNames {
		_ = os.Unsetenv(name)
	}
	os.Exit(m.Run())
}

func TestTestsRunWithoutAnEnvironmentProxy(t *testing.T) {
	for _, target := range []string{"http://192.0.2.1/a.crl", "https://192.0.2.1/a.crl"} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		require.NoError(t, err)
		proxyURL, err := http.ProxyFromEnvironment(req)
		require.NoError(t, err)
		require.Nil(t, proxyURL, target)
	}
}
