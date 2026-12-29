package ctlogs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInitLogSourceCustomStartIndexKeys(t *testing.T) {
	const treeSize, want = 10, 7
	srv := newShortPageLog(t, generateCertDER(t, "example.com"), treeSize, treeSize)
	mux := http.NewServeMux()
	mux.Handle("/logs/Argon2023/", http.StripPrefix("/logs/Argon2023", srv.Config.Handler))
	logSrv := httptest.NewServer(mux)
	t.Cleanup(logSrv.Close)
	// log list URLs end with a slash
	info := CTLogInfo{URL: logSrv.URL + "/logs/Argon2023/", Description: "Google 'Argon2023' log"}

	// the CLI lower-cases keys before passing them on
	keys := map[string]string{
		"source id":                  "google_argon2023_log",
		"source id with dashes":      "google-argon2023-log",
		"url":                        strings.ToLower(info.URL),
		"url without trailing slash": strings.ToLower(strings.TrimSuffix(info.URL, "/")),
	}
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			svc := &CTLogsService{options: defaultServiceOptions()}
			WithCustomStartIndex(key, want)(&svc.options)

			source, err := svc.initLogSource(context.Background(), info)
			if err != nil {
				t.Fatal(err)
			}
			if source.LastSize != want {
				t.Fatalf("key %q: start index = %d, want %d", key, source.LastSize, want)
			}
		})
	}
}

func TestInitLogSourceWithoutCustomStartIndex(t *testing.T) {
	const treeSize = 10
	srv := newShortPageLog(t, generateCertDER(t, "example.com"), treeSize, treeSize)
	svc := &CTLogsService{options: defaultServiceOptions()}
	WithCustomStartIndex("google_argon2023_log", 7)(&svc.options)

	source, err := svc.initLogSource(context.Background(), CTLogInfo{URL: srv.URL, Description: "Google 'Xenon2023' log"})
	if err != nil {
		t.Fatal(err)
	}
	if source.LastSize != treeSize {
		t.Fatalf("start index = %d, want the current end of the log, %d", source.LastSize, treeSize)
	}
}
