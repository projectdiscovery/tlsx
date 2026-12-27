package output

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNilOptions(t *testing.T) {
	w, err := New(nil)
	require.Nil(t, w)
	require.Error(t, err)
}
