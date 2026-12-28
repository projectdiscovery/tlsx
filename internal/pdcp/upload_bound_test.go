package pdcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// TestUploadReplyOverTheBoundIsRejected covers the reply bound: a server that
// answers 200 with more than the bound must fail the upload instead of having
// the whole body read into memory.
func TestUploadReplyOverTheBoundIsRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("a", int(maxUploadResponseBody)+1)))
	}))
	defer server.Close()

	writer, err := NewUploadWriterCallback(context.Background(), &pdcpauth.PDCPCredentials{Server: server.URL, APIKey: "key"}, nil)
	require.NoError(t, err)
	defer writer.Close()

	err = writer.upload([]byte(`[]`))
	require.Error(t, err)
	require.Contains(t, err.Error(), "body exceeds")
}

// TestUploadReplyAtTheBoundIsAccepted is the other side of the same check: a
// reply of exactly the bound is still a reply and has to be parsed.
func TestUploadReplyAtTheBoundIsAccepted(t *testing.T) {
	const id = "assetid"
	prefix := `{"asset_id":"` + id + `","pad":"`
	suffix := `"}`
	body := prefix + strings.Repeat("a", int(maxUploadResponseBody)-len(prefix)-len(suffix)) + suffix
	require.Equal(t, int(maxUploadResponseBody), len(body))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	writer, err := NewUploadWriterCallback(context.Background(), &pdcpauth.PDCPCredentials{Server: server.URL, APIKey: "key"}, nil)
	require.NoError(t, err)
	defer writer.Close()

	require.NoError(t, writer.upload([]byte(`[]`)))
	require.Equal(t, id, writer.assetGroupID)
}
