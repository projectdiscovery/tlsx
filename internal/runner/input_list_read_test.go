package runner

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// Test_InputListLongLine_normalizeAndQueueInputs covers a machine generated
// list that puts thousands of comma separated targets on one line: it is
// longer than bufio's default 64 KiB token, and it must be read whole rather
// than ending the read with the rest of the file dropped.
func Test_InputListLongLine_normalizeAndQueueInputs(t *testing.T) {
	var line strings.Builder
	for i := 0; i < 5000; i++ {
		if i > 0 {
			line.WriteByte(',')
		}
		line.WriteString("127.0.0.1:443")
	}
	content := line.String() + "\n127.0.0.2:443\n"
	require.Greater(t, len(line.String()), bufio.MaxScanTokenSize)

	path := filepath.Join(t.TempDir(), "targets.txt")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	runner := &Runner{options: &clients.Options{InputList: path}}
	inputs := make(chan taskInput, 5001)
	require.NoError(t, runner.normalizeAndQueueInputs(inputs))
	// every target of the long line, and the line after it, is queued
	require.Len(t, inputs, 5001)
}

// Test_InputListReadError_normalizeAndQueueInputs covers a targets file that
// opens but cannot be read to the end. bufio.Scanner stops on a token it
// cannot hold and reports it through Err(); without that check the scan ends
// normally with a truncated target list and no error.
func Test_InputListReadError_normalizeAndQueueInputs(t *testing.T) {
	token := "127.0.0.1:443,"
	// a single comma separated line past the reader's limit, the shape of a
	// machine generated list
	longLine := strings.Repeat(token, maxInputLineSize/len(token)+1)
	content := "127.0.0.1:443,127.0.0.2:443\n" + longLine + "\n"

	path := filepath.Join(t.TempDir(), "targets.txt")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	runner := &Runner{options: &clients.Options{InputList: path}}
	inputs := make(chan taskInput, 8)
	err := runner.normalizeAndQueueInputs(inputs)
	require.Error(t, err, "a targets file that cannot be read to the end must be reported")
	// the targets read before the failure are still queued and scanned
	require.Len(t, inputs, 2)
}

// Test_InputListLineAtLimit_normalizeAndQueueInputs pins the boundary the
// limit names: a line of exactly maxInputLineSize bytes is read whole, and a
// line one byte longer is reported. The reader needs room for the line ending
// after the line itself, so a buffer of exactly the limit rejected the line
// the limit was meant to allow.
func Test_InputListLineAtLimit_normalizeAndQueueInputs(t *testing.T) {
	atLimit := strings.Repeat("a", maxInputLineSize)
	path := filepath.Join(t.TempDir(), "targets.txt")
	require.NoError(t, os.WriteFile(path, []byte(atLimit+"\n127.0.0.2:443\n"), 0o600))

	runner := &Runner{options: &clients.Options{InputList: path}}
	inputs := make(chan taskInput, 4)
	require.NoError(t, runner.normalizeAndQueueInputs(inputs), "a line of exactly the limit must be read")
	close(inputs)
	var queued []taskInput
	for task := range inputs {
		queued = append(queued, task)
	}
	// the long line is consumed whole, so the line after it is still read;
	// the long line itself is not a host and queues nothing
	require.Len(t, queued, 1, "the line after the long one is still read")
	require.Equal(t, "127.0.0.2", queued[0].host)

	overLimit := strings.Repeat("a", maxInputLineSize+1)
	require.NoError(t, os.WriteFile(path, []byte(overLimit+"\n"), 0o600))
	inputs = make(chan taskInput, 4)
	require.Error(t, runner.normalizeAndQueueInputs(inputs), "a line past the limit must be reported")
}
