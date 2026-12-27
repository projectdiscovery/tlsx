package tlsx_test

import (
	"testing"

	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/auto"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	"github.com/stretchr/testify/require"
)

func TestNilOptions(t *testing.T) {
	t.Run("tlsx.New", func(t *testing.T) {
		svc, err := tlsx.New(nil)
		require.Nil(t, svc)
		require.Error(t, err)
	})

	t.Run("tlsx.ValidateQUIC", func(t *testing.T) {
		err := tlsx.ValidateQUIC(nil)
		require.Error(t, err)
	})

	t.Run("tls.New", func(t *testing.T) {
		c, err := tls.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("ztls.New", func(t *testing.T) {
		c, err := ztls.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("auto.New", func(t *testing.T) {
		c, err := auto.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})

	t.Run("openssl.New", func(t *testing.T) {
		c, err := openssl.New(nil)
		require.Nil(t, c)
		require.Error(t, err)
	})
}
