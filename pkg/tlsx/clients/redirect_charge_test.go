package clients

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRevocationRedirectConsumesTheCertificateBudget makes the charge on a
// redirect visible at the budget boundary. With two fetches left, the second
// redirect is the last one allowed and the third is refused; a redirect handler
// that does not charge the certificate would keep following them to the
// redirect cap instead, which sits below the fetch budget and so hides the loss.
func TestRevocationRedirectConsumesTheCertificateBudget(t *testing.T) {
	check := &revocationCheck{now: time.Now()}
	check.fetches = maxRevocationFetches - 2

	via := []*http.Request{httptest.NewRequest(http.MethodGet, "https://example.test/crl", nil)}
	withBudget := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "https://example.test/crl", nil)
		return req.WithContext(context.WithValue(req.Context(), revocationCheckKey{}, check))
	}

	for i := 0; i < 2; i++ {
		require.NoError(t, chargeRevocationRedirect(withBudget(), via), "redirect %d is inside the budget", i+1)
	}
	require.ErrorIs(t, chargeRevocationRedirect(withBudget(), via), errRevocationBudget, "the third redirect is past the certificate's budget")
	require.Equal(t, maxRevocationFetches, check.fetches, "each redirect charged exactly one fetch")
}
