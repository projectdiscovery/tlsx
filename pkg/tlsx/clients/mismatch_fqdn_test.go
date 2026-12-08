package clients

import "testing"

// A host written as a fully qualified name, with a trailing dot, is the same
// host as the one in the certificate.
func TestIsMisMatchedCertTrailingDot(t *testing.T) {
	for _, c := range []struct {
		host  string
		names []string
	}{
		{"example.com.", []string{"example.com"}},
		{"a.example.com.", []string{"*.example.com"}},
		{"example.com", []string{"example.com."}},
	} {
		if IsMisMatchedCert(c.host, c.names) {
			t.Errorf("IsMisMatchedCert(%q, %q) = true, want false", c.host, c.names)
		}
	}
	if !IsMisMatchedCert("other.com.", []string{"example.com"}) {
		t.Error("a different host must still mismatch")
	}
}
