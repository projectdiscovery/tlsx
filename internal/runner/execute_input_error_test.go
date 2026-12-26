package runner

import (
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// Test_ExecuteReportsInputListReadError covers the scan as a user runs it: a
// targets file that cannot be read to the end must fail the run, not end it
// with a clean exit and no message. A directory given to -l opens, so the
// failure surfaces when the list is read.
func Test_ExecuteReportsInputListReadError(t *testing.T) {
	runner := &Runner{
		options:     &clients.Options{InputList: t.TempDir(), Concurrency: 1},
		hasStdinSet: true,
	}
	err := runner.Execute()
	require.Error(t, err, "a targets file that cannot be read must fail the scan")
}
