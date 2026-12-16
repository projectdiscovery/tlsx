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

// Test_InputListReadError_normalizeAndQueueInputs covers a targets file that
// opens but cannot be read to the end. bufio.Scanner stops on a token it
// cannot hold and reports it through Err(); without that check the scan ends
// normally with a truncated target list and no error.
func Test_InputListReadError_normalizeAndQueueInputs(t *testing.T) {
	token := "127.0.0.1:443,"
	// a single comma separated line past bufio.MaxScanTokenSize, the shape of
	// a machine generated list
	longLine := strings.Repeat(token, bufio.MaxScanTokenSize/len(token)+1)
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
