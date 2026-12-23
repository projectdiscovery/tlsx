package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/tlsx/internal/runner"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/stretchr/testify/require"
)

// TestValidateTLSGroupsFlag ensures an explicitly empty -tls-groups value is
// rejected instead of silently running with the default groups.
func TestValidateTLSGroupsFlag(t *testing.T) {
	cases := []struct {
		args    []string
		wantErr bool
	}{
		{args: nil},
		{args: []string{"-tg", "X25519"}},
		{args: []string{"-tls-groups", "X25519,CurveP256"}},
		{args: []string{"-tg", ""}, wantErr: true},
		{args: []string{"-tls-groups", ","}, wantErr: true},
		{args: []string{"-tg", " "}, wantErr: true},
	}
	for _, tc := range cases {
		var groups goflags.StringSlice
		flagSet := goflags.NewFlagSet()
		flagSet.StringSliceVarP(&groups, "tls-groups", "tg", nil, "", goflags.FileCommaSeparatedStringSliceOptions)
		require.NoError(t, flagSet.CommandLine.Parse(tc.args))

		err := validateTLSGroupsFlag(flagSet, groups)
		if tc.wantErr {
			require.Error(t, err, "%q", tc.args)
		} else {
			require.NoError(t, err, "%q", tc.args)
		}
	}
}

func TestValidateResolversFlag(t *testing.T) {
	empty := t.TempDir() + "/empty.txt"
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	blank := t.TempDir() + "/blank.txt"
	require.NoError(t, os.WriteFile(blank, []byte("\n \n"), 0o600))
	valid := t.TempDir() + "/resolvers.txt"
	require.NoError(t, os.WriteFile(valid, []byte("1.1.1.1\n"), 0o600))

	cases := []struct {
		args    []string
		wantErr bool
	}{
		{args: nil},
		{args: []string{"-r", "1.1.1.1"}},
		{args: []string{"-r", valid}},
		{args: []string{"-r", empty}, wantErr: true},
		{args: []string{"-r", blank}, wantErr: true},
		{args: []string{"-r", ""}, wantErr: true},
		{args: []string{"-r", ","}, wantErr: true},
	}
	for _, tc := range cases {
		var resolvers goflags.StringSlice
		flagSet := goflags.NewFlagSet()
		flagSet.StringSliceVarP(&resolvers, "resolvers", "r", nil, "", goflags.FileCommaSeparatedStringSliceOptions)
		require.NoError(t, flagSet.CommandLine.Parse(tc.args))

		err := validateResolversFlag(flagSet, resolvers)
		if tc.wantErr {
			require.Error(t, err, "%q", tc.args)
		} else {
			require.NoError(t, err, "%q", tc.args)
		}
	}
}

func TestValidateTLSVersionFlag(t *testing.T) {
	for _, tc := range []struct {
		name    string
		min     string
		max     string
		wantErr bool
	}{
		{"both empty", "", "", false},
		{"valid min", "tls12", "", false},
		{"valid max", "", "tls13", false},
		{"valid pair", "tls10", "tls13", false},
		{"equal pair", "tls12", "tls12", false},
		{"ssl30 accepted", "ssl30", "tls11", false},
		{"bogus min", "tls99", "", true},
		{"bogus max", "", "tls2", true},
		{"case sensitive", "TLS12", "", true},
		{"min newer than max", "tls13", "tls12", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTLSVersionFlag(tc.min, tc.max)
			if tc.wantErr && err == nil {
				t.Fatalf("expected an error for min=%q max=%q", tc.min, tc.max)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for min=%q max=%q: %v", tc.min, tc.max, err)
			}
		})
	}
}

// TestValidateHashFlag ensures an unsupported -hash algorithm is rejected
// instead of printing an empty "[]" block next to the host.
func TestValidateHashFlag(t *testing.T) {
	cases := []struct {
		hash    string
		wantErr bool
	}{
		{hash: ""},
		{hash: "md5"},
		{hash: "sha1"},
		{hash: "sha256"},
		{hash: "md5,sha1,sha256"},
		{hash: "foo", wantErr: true},
		{hash: "MD5", wantErr: true},
		{hash: "sha512", wantErr: true},
		{hash: "md5,foo", wantErr: true},
		{hash: "md5,,sha1", wantErr: true},
		{hash: "md5,", wantErr: true},
	}
	for _, tc := range cases {
		err := validateHashFlag(tc.hash)
		if tc.wantErr {
			require.Error(t, err, "%q", tc.hash)
		} else {
			require.NoError(t, err, "%q", tc.hash)
		}
	}
}

// isolateReadFlags resets package-level flag state, redirects user config
// directories to a temporary directory, and pins stdin to os.DevNull so
// readFlags tests are independent of the host environment.
func isolateReadFlags(t *testing.T) {
	t.Helper()

	configDir := t.TempDir()
	t.Setenv("HOME", configDir)
	t.Setenv("USERPROFILE", configDir)
	t.Setenv("XDG_CONFIG_HOME", configDir)
	t.Setenv("APPDATA", configDir)

	prevDisableMigration := goflags.DisableAutoConfigMigration
	goflags.DisableAutoConfigMigration = true

	prevOptions := options
	prevCfgFile := cfgFile
	prevHealthCheck := runHealthCheck
	options = &clients.Options{}
	cfgFile = ""

	prevStdin := os.Stdin
	devNull, err := os.Open(os.DevNull)
	require.NoError(t, err)
	os.Stdin = devNull

	t.Cleanup(func() {
		os.Stdin = prevStdin
		_ = devNull.Close()
		options = prevOptions
		cfgFile = prevCfgFile
		runHealthCheck = prevHealthCheck
		goflags.DisableAutoConfigMigration = prevDisableMigration
	})
}

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// TestReadFlagsConfigMergeOrder ensures -config values are merged before CT
// logs validation/defaults and health-check handling run.
func TestReadFlagsConfigMergeOrder(t *testing.T) {
	t.Run("config host disables default ct-logs and passes runner.New", func(t *testing.T) {
		isolateReadFlags(t)
		cfg := writeConfigFile(t, "host:\n  - example.com\n")

		require.NoError(t, readFlags("-config", cfg))
		require.False(t, options.CTLogs)
		require.False(t, options.SAN)
		require.Equal(t, []string{"example.com"}, []string(options.Inputs))

		options.DisableUpdateCheck = true
		r, err := runner.New(options)
		require.NoError(t, err)
		require.NotNil(t, r)
		require.NoError(t, r.Close())
	})

	t.Run("config host with probe passes runner.New", func(t *testing.T) {
		isolateReadFlags(t)
		cfg := writeConfigFile(t, "host:\n  - example.com\ntls-version: true\n")

		require.NoError(t, readFlags("-config", cfg))
		require.False(t, options.CTLogs)
		require.False(t, options.SAN)
		require.True(t, options.TLSVersion)
		require.Equal(t, []string{"example.com"}, []string(options.Inputs))

		options.DisableUpdateCheck = true
		r, err := runner.New(options)
		require.NoError(t, err)
		require.NotNil(t, r)
		require.NoError(t, r.Close())
	})

	t.Run("config host with quic and probe passes runner.New", func(t *testing.T) {
		isolateReadFlags(t)
		cfg := writeConfigFile(t, "host:\n  - example.com\nquic: true\ntls-version: true\n")

		require.NoError(t, readFlags("-config", cfg))
		require.False(t, options.CTLogs)
		require.False(t, options.SAN)
		require.True(t, options.QUIC)
		require.True(t, options.TLSVersion)

		options.DisableUpdateCheck = true
		r, err := runner.New(options)
		require.NoError(t, err)
		require.NotNil(t, r)
		require.Equal(t, "ctls", options.ScanMode)
		require.NoError(t, r.Close())
	})

	t.Run("config list disables default ct-logs", func(t *testing.T) {
		isolateReadFlags(t)
		listPath := filepath.Join(t.TempDir(), "targets.txt")
		require.NoError(t, os.WriteFile(listPath, []byte("example.com\n"), 0o600))
		cfg := writeConfigFile(t, "list: '"+strings.ReplaceAll(listPath, "'", "''")+"'\n")

		require.NoError(t, readFlags("-config", cfg))
		require.False(t, options.CTLogs)
		require.False(t, options.SAN)
		require.Equal(t, listPath, options.InputList)
	})

	t.Run("cli host with config ct-logs returns mutual exclusion error", func(t *testing.T) {
		isolateReadFlags(t)
		cfg := writeConfigFile(t, "ct-logs: true\n")

		err := readFlags("-u", "example.com", "-config", cfg)
		require.ErrorContains(t, err, "CT logs mode (-ctl) and input mode (-u/-l/stdin) cannot be used together")
	})

	t.Run("config ct-logs without inputs enables ct-logs and san", func(t *testing.T) {
		isolateReadFlags(t)
		cfg := writeConfigFile(t, "ct-logs: true\n")

		require.NoError(t, readFlags("-config", cfg))
		require.True(t, options.CTLogs)
		require.True(t, options.SAN)
	})

	t.Run("config without inputs or ct-logs defaults ct-logs and san", func(t *testing.T) {
		isolateReadFlags(t)
		cfg := writeConfigFile(t, "timeout: 10\n")

		require.NoError(t, readFlags("-config", cfg))
		require.Equal(t, 10, options.Timeout)
		require.True(t, options.CTLogs)
		require.True(t, options.SAN)
	})

	t.Run("config overrides default config ct-logs with host and ct-logs false", func(t *testing.T) {
		isolateReadFlags(t)
		defaultCfgPath, err := goflags.NewFlagSet().GetConfigFilePath()
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(defaultCfgPath), 0o700))
		require.NoError(t, os.WriteFile(defaultCfgPath, []byte("ct-logs: true\n"), 0o600))

		cfg := writeConfigFile(t, "host:\n  - example.com\nct-logs: false\n")

		require.NoError(t, readFlags("-config", cfg))
		require.False(t, options.CTLogs)
		require.False(t, options.SAN)
		require.Equal(t, []string{"example.com"}, []string(options.Inputs))
	})

	t.Run("config health-check triggers health check without mutating ct-logs", func(t *testing.T) {
		isolateReadFlags(t)
		called := false
		runHealthCheck = func(*goflags.FlagSet) {
			called = true
		}
		cfg := writeConfigFile(t, "hc: true\n")

		require.NoError(t, readFlags("-config", cfg))
		require.True(t, options.HealthCheck)
		require.False(t, options.CTLogs)
		require.False(t, options.SAN)
		require.True(t, called)
	})

	t.Run("cli health-check runs even when config sets ct-logs alongside cli host", func(t *testing.T) {
		isolateReadFlags(t)
		called := false
		runHealthCheck = func(*goflags.FlagSet) {
			called = true
		}
		cfg := writeConfigFile(t, "ct-logs: true\n")

		require.NoError(t, readFlags("-u", "example.com", "-config", cfg, "-hc"))
		require.True(t, options.HealthCheck)
		require.True(t, called)
	})

	t.Run("cli health-check runs even with missing config file", func(t *testing.T) {
		isolateReadFlags(t)
		called := false
		runHealthCheck = func(*goflags.FlagSet) {
			called = true
		}
		missingCfg := filepath.Join(t.TempDir(), "missing.yaml")

		require.NoError(t, readFlags("-hc", "-config", missingCfg))
		require.True(t, options.HealthCheck)
		require.True(t, called)
	})

	t.Run("config hash remains validated after merge", func(t *testing.T) {
		isolateReadFlags(t)
		badHashCfg := writeConfigFile(t, "host:\n  - example.com\nhash: bogus\n")
		require.ErrorContains(t, readFlags("-config", badHashCfg), "hash: unsupported algorithm")
	})

	t.Run("config tls-version remains validated after merge", func(t *testing.T) {
		isolateReadFlags(t)
		badVersionCfg := writeConfigFile(t, "host:\n  - example.com\nmin-version: tls13\nmax-version: tls12\n")
		require.ErrorContains(t, readFlags("-config", badVersionCfg), "min-version")
	})
}
