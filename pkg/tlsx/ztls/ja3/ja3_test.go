package ja3

import (
	"crypto/md5"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zmap/zcrypto/tls"
)

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestGetJa3sHashKnownVectors(t *testing.T) {
	cases := []struct {
		name        string
		serverHello *tls.ServerHello
		wantRaw     string
		wantHash    string
	}{
		{
			name: "salesforce_ja3s_vector",
			serverHello: &tls.ServerHello{
				Version:              tls.VersionTLS10, // 769
				CipherSuite:          0x002f,           // 47
				ExtensionIdentifiers: []uint16{65281, 0, 11, 35, 5, 16},
			},
			wantRaw:  "769,47,65281-0-11-35-5-16",
			wantHash: "836ce314215654b5b1f85f97c73e506f",
		},
		{
			name: "no_extensions_nil",
			serverHello: &tls.ServerHello{
				Version:     tls.VersionTLS10, // 769
				CipherSuite: 0x002f,           // 47
			},
			wantRaw:  "769,47,",
			wantHash: "18e962e106761869a61045bed0e81c2c",
		},
		{
			name: "no_extensions_empty_slice",
			serverHello: &tls.ServerHello{
				Version:              tls.VersionTLS10, // 769
				CipherSuite:          0x002f,           // 47
				ExtensionIdentifiers: []uint16{},
			},
			wantRaw:  "769,47,",
			wantHash: "18e962e106761869a61045bed0e81c2c",
		},
		{
			name: "single_extension_no_trailing_separator",
			serverHello: &tls.ServerHello{
				Version:              tls.VersionTLS12, // 771
				CipherSuite:          0xc02f,           // 49199
				ExtensionIdentifiers: []uint16{23},
			},
			wantRaw:  "771,49199,23",
			wantHash: "083a17d1eee567193ca26e03736db9e5",
		},
		{
			name: "tls13_supported_versions_then_key_share",
			serverHello: &tls.ServerHello{
				Version:              tls.VersionTLS12, // 771 (legacy_version on wire)
				CipherSuite:          0x1301,           // 4865
				ExtensionIdentifiers: []uint16{43, 51},
			},
			wantRaw:  "771,4865,43-51",
			wantHash: "f4febc55ea12b31ae17cfb7e614afda8",
		},
		{
			name: "tls13_key_share_then_supported_versions",
			serverHello: &tls.ServerHello{
				Version:              tls.VersionTLS12, // 771 (legacy_version on wire)
				CipherSuite:          0x1301,           // 4865
				ExtensionIdentifiers: []uint16{51, 43},
			},
			wantRaw:  "771,4865,51-43",
			wantHash: "eb1d94daa7e0344597e756a1fb6e7054",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.wantHash, md5Hex(tc.wantRaw))
			require.Equal(t, tc.wantHash, GetJa3sHash(tc.serverHello))
		})
	}
}

func TestGetJa3sHashWireOrderPrecedence(t *testing.T) {
	first := GetJa3sHash(&tls.ServerHello{
		Version:              tls.VersionTLS12,
		CipherSuite:          0x1301,
		ExtensionIdentifiers: []uint16{43, 51},
	})
	second := GetJa3sHash(&tls.ServerHello{
		Version:              tls.VersionTLS12,
		CipherSuite:          0x1301,
		ExtensionIdentifiers: []uint16{51, 43},
	})
	require.NotEqual(t, first, second)
	require.Equal(t, md5Hex("771,4865,43-51"), first)
	require.Equal(t, md5Hex("771,4865,51-43"), second)

	// When ExtensionIdentifiers is populated, it must be used verbatim in wire
	// order without duplicating or reordering via legacy boolean fields.
	withLegacyFields := GetJa3sHash(&tls.ServerHello{
		Version:              tls.VersionTLS12,
		CipherSuite:          0xc02f,
		OcspStapling:         true,
		TicketSupported:      true,
		ExtendedMasterSecret: true,
		ExtensionIdentifiers: []uint16{23, 35, 5},
	})
	require.Equal(t, md5Hex("771,49199,23-35-5"), withLegacyFields)
}

func TestGetJa3sHashGREASEFiltering(t *testing.T) {
	t.Run("mixed_grease_and_valid", func(t *testing.T) {
		got := GetJa3sHash(&tls.ServerHello{
			Version:              tls.VersionTLS12,
			CipherSuite:          0x1301,
			ExtensionIdentifiers: []uint16{0x0a0a, 43, 0x1a1a, 51, 0xfafa},
		})
		require.Equal(t, md5Hex("771,4865,43-51"), got)
	})

	t.Run("all_grease_leaves_empty_extensions", func(t *testing.T) {
		got := GetJa3sHash(&tls.ServerHello{
			Version:              tls.VersionTLS10,
			CipherSuite:          0x002f,
			ExtensionIdentifiers: []uint16{0x0a0a, 0x2a2a, 0xfafa},
		})
		require.Equal(t, "18e962e106761869a61045bed0e81c2c", got)
		require.Equal(t, md5Hex("769,47,"), got)
	})

	t.Run("asymmetric_non_grease_retained", func(t *testing.T) {
		got := GetJa3sHash(&tls.ServerHello{
			Version:              tls.VersionTLS12,
			CipherSuite:          0x1301,
			ExtensionIdentifiers: []uint16{0x0a1a, 43, 0x1a0a, 51, 0xfa0a},
		})
		require.Equal(t, md5Hex("771,4865,2586-43-6666-51-64010"), got)
	})
}

func TestGetJa3sHashSyntheticFallback(t *testing.T) {
	sh := &tls.ServerHello{
		Version:              tls.VersionTLS12,
		CipherSuite:          0xc02f,
		OcspStapling:         true,
		TicketSupported:      true,
		SecureRenegotiation:  true,
		HeartbeatSupported:   true,
		ExtendedRandom:       []byte{0x01, 0x02},
		ExtendedMasterSecret: true,
		UnknownExtensions: [][]byte{
			{0x00, 0x10, 0x00, 0x00}, // extension 16 (ALPN)
			{0x01},                   // malformed short entry, must be skipped safely
		},
	}

	require.Equal(t, md5Hex("771,49199,5-35-65281-15-40-23-16"), GetJa3sHash(sh))
}

func TestGetJa3sHashNil(t *testing.T) {
	require.Empty(t, GetJa3sHash(nil))
}

func TestGetJa3HashNil(t *testing.T) {
	require.Empty(t, GetJa3Hash(nil))
}

func TestGetJa3HashUnknownExtensionsShortEntry(t *testing.T) {
	ch := &tls.ClientHello{
		Version:      tls.VersionTLS12,
		CipherSuites: []tls.CipherSuiteID{0xc02f},
		UnknownExtensions: [][]byte{
			{0x00, 0x10, 0x00, 0x00}, // extension 16 (ALPN)
			{},                       // empty entry, must be skipped safely
			{0x01},                   // 1-byte entry, must be skipped safely
		},
	}

	require.Equal(t, md5Hex("771,49199,16,,"), GetJa3Hash(ch))
}
