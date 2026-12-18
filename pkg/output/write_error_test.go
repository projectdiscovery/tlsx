package output

import (
	"bufio"
	"errors"
	"sync"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// A failed write to the output file must be returned, not dropped, so the
// caller can report it. The error was wrapped from the (nil) format error.
func TestStandardWriterReturnsOutputFileWriteError(t *testing.T) {
	w := &StandardWriter{
		json:        true,
		outputFile:  &fileWriter{writer: bufio.NewWriterSize(failingWriter{}, 16)},
		outputMutex: &sync.Mutex{},
	}
	err := w.Write(&clients.Response{Host: "example.com", Port: "443", ProbeStatus: true})
	require.Error(t, err)
	require.Contains(t, err.Error(), "disk full")
}
