package ctlogs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestInitializeSourcesRejectsErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("<html>unavailable</html>"))
	}))
	defer srv.Close()
	old := logListURL
	logListURL = srv.URL
	defer func() { logListURL = old }()

	svc := &CTLogsService{ctx: context.Background()}
	err := svc.initializeSources()
	require.Error(t, err)
	require.Contains(t, err.Error(), "503")
}

func TestInitializeSourcesHonorsCancellation(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	old := logListURL
	logListURL = srv.URL
	defer func() { logListURL = old }()

	ctx, cancel := context.WithCancel(context.Background())
	svc := &CTLogsService{ctx: ctx}
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	done := make(chan error, 1)
	go func() { done <- svc.initializeSources() }()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("initializeSources ignored context cancellation")
	}
}
