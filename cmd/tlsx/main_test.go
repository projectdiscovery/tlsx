package main

import (
	"os"
	"testing"

	"github.com/projectdiscovery/goflags"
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
