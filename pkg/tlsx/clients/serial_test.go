package clients

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFormatToSerialNumber(t *testing.T) {
	require.Equal(t, "", FormatToSerialNumber(nil))
	require.Equal(t, "00", FormatToSerialNumber(big.NewInt(0)))
	require.Equal(t, "07:5B:CD:15", FormatToSerialNumber(big.NewInt(123456789)))
}
