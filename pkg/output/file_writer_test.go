package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFileWriter_FlushesOnWrite(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.txt")

	w, err := newFileOutputWriter(outPath)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, w.Close())
	}()

	require.NoError(t, w.Write([]byte("example.com:443")))

	got, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "example.com:443\n", string(got))

	require.NoError(t, w.Write([]byte("second.example.com:443")))

	got, err = os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "example.com:443\nsecond.example.com:443\n", string(got))
}
