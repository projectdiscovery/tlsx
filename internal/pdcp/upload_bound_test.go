package pdcp

import (
	"context"
	"io"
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

// countingReader records how much was read from it and offers four times the
// bound, the way a server that streams a reply would. It stops there so an
// unbounded read fails the assertion instead of filling memory.
type countingReader struct {
	read  int64
	limit int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.limit == 0 {
		c.limit = 4 * (int64(maxUploadResponseBody) + 1)
	}
	if c.read >= c.limit {
		return 0, io.EOF
	}
	n := int64(len(p))
	if remaining := c.limit - c.read; n > remaining {
		n = remaining
	}
	c.read += n
	return int(n), nil
}

// The bound has to stop the read, not only reject the result: a reply that keeps
// arriving must not be read to its end before the size is looked at.
func TestReadBoundedReplyStopsAtTheBound(t *testing.T) {
	reader := &countingReader{}
	bin, err := readBoundedReply(reader)
	require.NoError(t, err)
	require.Len(t, bin, int(maxUploadResponseBody)+1, "the read stops one byte past the bound")
	require.Equal(t, int64(maxUploadResponseBody)+1, reader.read, "nothing past the bound is read")
}
