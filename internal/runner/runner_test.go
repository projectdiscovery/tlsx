package runner

import (
	"os"
	"testing"

	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Normal input
func Test_InputDomain_processInputItem(t *testing.T) {
	options := &clients.Options{
		Ports: []string{"443"},
	}
	runner := &Runner{options: options}

	inputs := make(chan taskInput)
	domain := "www.example.com"
	expected := []taskInput{
		{
			host: "www.example.com",
			port: "443",
		},
	}
	go func() {
		runner.processInputItem(domain, inputs)
		defer close(inputs)
	}()
	var got []taskInput
	for task := range inputs {
		got = append(got, task)
	}
	require.ElementsMatch(t, expected, got, "could not get correct taskInputs")
}

func Test_InputForMultipleIps_processInputItem(t *testing.T) {
	options := &clients.Options{
		Ports:      []string{"443"},
		ScanAllIPs: true,
	}
	runner := &Runner{options: options}
	dnsOptions := dnsx.DefaultOptions
	dnsOptions.MaxRetries = 3
	dnsOptions.Hostsfile = true
	dnsclient, err := dnsx.New(dnsOptions)
	require.Nil(t, err, "failed to create dns client")
	runner.dnsclient = dnsclient

	inputs := make(chan taskInput)
	domain := "one.one.one.one"
	expected := []taskInput{
		{
			host: "one.one.one.one",
			ip:   "1.1.1.1",
			port: "443",
		},
		{
			host: "one.one.one.one",
			ip:   "1.0.0.1",
			port: "443",
		},
	}
	go func() {
		runner.processInputItem(domain, inputs)
		defer close(inputs)
	}()
	var got []taskInput
	for task := range inputs {
		got = append(got, task)
	}
	require.ElementsMatch(t, expected, got, "could not get correct taskInputs")
}

func Test_InputCIDR_processInputItem(t *testing.T) {
	options := &clients.Options{
		Ports: []string{"443"},
	}
	runner := &Runner{options: options}

	inputs := make(chan taskInput)
	inputCIDR := "173.0.84.0/30"
	expected := []taskInput{
		{
			host: "173.0.84.0",
			port: "443",
		}, {
			host: "173.0.84.1",
			port: "443",
		},
		{
			host: "173.0.84.2",
			port: "443",
		}, {
			host: "173.0.84.3",
			port: "443",
		},
	}
	go func() {
		runner.processInputItem(inputCIDR, inputs)
		defer close(inputs)
	}()
	var got []taskInput
	for task := range inputs {
		got = append(got, task)
	}
	require.ElementsMatch(t, expected, got, "could not get correct taskInputs")
}

func Test_InputASN_processInputItem(t *testing.T) {

	// skip if keys are missing
	h := pdcp.PDCPCredHandler{}
	_, err := h.GetCreds()
	if err != nil {
		t.Skip("skipping ASN test as keys are missing")
	}

	options := &clients.Options{
		Ports: []string{"443"},
	}
	runner := &Runner{options: options}
	inputs := make(chan taskInput)

	asn := "AS14421"
	go func() {
		runner.processInputItem(asn, inputs)
		defer close(inputs)
	}()
	var got []taskInput
	for task := range inputs {
		got = append(got, task)
	}
	if len(got) == 0 {
		t.Skip("skipping ASN test: lookup returned no results (API key may be invalid or network unavailable)")
	}
	for _, task := range got {
		require.Equal(t, "443", task.port, "all tasks should use port 443")
		require.NotEmpty(t, task.host, "all tasks should have a host")
	}
}

func Test_RevokedCert_processInputItem(t *testing.T) {
	options := &clients.Options{
		Ports:   []string{"443"},
		Revoked: true,
	}
	runner := &Runner{options: options}

	inputs := make(chan taskInput)
	domain := "revoked.badssl.com"
	expected := []taskInput{
		{
			host: "revoked.badssl.com",
			port: "443",
		},
	}
	go func() {
		runner.processInputItem(domain, inputs)
		defer close(inputs)
	}()
	var got []taskInput
	for task := range inputs {
		got = append(got, task)
	}
	require.ElementsMatch(t, expected, got, "could not get correct taskInputs")
}

func Test_SelfSignedCert_processInputItem(t *testing.T) {
	options := &clients.Options{
		Ports:      []string{"443"},
		SelfSigned: true,
	}
	runner := &Runner{options: options}

	inputs := make(chan taskInput)
	domain := "self-signed.badssl.com"
	expected := []taskInput{
		{
			host: "self-signed.badssl.com",
			port: "443",
		},
	}
	go func() {
		runner.processInputItem(domain, inputs)
		defer close(inputs)
	}()
	var got []taskInput
	for task := range inputs {
		got = append(got, task)
	}
	require.ElementsMatch(t, expected, got, "could not get correct taskInputs")
}

func Test_CTLogsModeValidation(t *testing.T) {
	// Test that CT logs mode and input mode cannot be used together
	// This validation is now done in the main package, so this test should be removed
	// or modified to test the actual runner behavior
	t.Skip("Validation is now handled in main package")
}

func Test_CTLogsModeDefaultEnabled(t *testing.T) {
	// Test that CT logs mode is enabled by default when no input is provided
	options := &clients.Options{
		// No inputs provided
	}

	runner := &Runner{options: options}
	runner.hasStdin = false // Simulate no stdin

	// The validation logic is now in main package, so we'll test the runner behavior
	// when CT logs mode is already set
	options.CTLogs = true
	options.SAN = true

	err := runner.validateOptions()
	require.NoError(t, err)
	assert.True(t, options.CTLogs)
	assert.True(t, options.SAN)
}

func Test_CTLogsModeWithInputDisabled(t *testing.T) {
	// Test that CT logs mode is NOT enabled when input is provided
	options := &clients.Options{
		Inputs: []string{"example.com"},
		CTLogs: false, // Explicitly disabled
	}

	runner := &Runner{options: options}
	runner.hasStdin = false

	err := runner.validateOptions()
	require.NoError(t, err)
	assert.False(t, options.CTLogs)
}

func Test_CTLogsModeWithStdinDisabled(t *testing.T) {
	// Test that CT logs mode is NOT enabled when stdin has data
	options := &clients.Options{
		CTLogs: false, // Explicitly disabled
	}

	runner := &Runner{options: options}
	runner.hasStdin = true    // Simulate stdin has data
	runner.hasStdinSet = true // Mark that hasStdin was manually set

	err := runner.validateOptions()
	require.NoError(t, err)
	assert.False(t, options.CTLogs)
}

func Test_CTLogsModeExplicitEnabled(t *testing.T) {
	// Test that explicit CT logs mode works correctly
	options := &clients.Options{
		CTLogs: true,
		SAN:    true, // SAN should be enabled by default in CT logs mode
	}

	runner := &Runner{options: options}
	runner.hasStdin = false

	err := runner.validateOptions()
	require.NoError(t, err)
	assert.True(t, options.CTLogs)
	assert.True(t, options.SAN)
}

func Test_CTLogsModeWithSANOverride(t *testing.T) {
	// Test that SAN can be overridden when CT logs mode is enabled
	options := &clients.Options{
		CTLogs: true,
		SAN:    false, // Explicitly disable SAN
	}

	runner := &Runner{options: options}
	runner.hasStdin = false

	err := runner.validateOptions()
	require.NoError(t, err)
	assert.True(t, options.CTLogs)
	assert.False(t, options.SAN) // Should respect explicit SAN setting
}

func Test_CTLogsModePortsDefault(t *testing.T) {
	// Test that default ports are set when CT logs mode is enabled
	options := &clients.Options{
		CTLogs: true,
		// No ports specified
	}

	runner := &Runner{options: options}
	runner.hasStdin = false

	err := runner.validateOptions()
	require.NoError(t, err)
	// The ports should be set to default 443
	assert.Len(t, options.Ports, 1)
	assert.Equal(t, "443", options.Ports[0])
}

func Test_CTLogsModeExecute(t *testing.T) {
	// Test that CT logs mode execution path is taken
	options := &clients.Options{
		CTLogs: true,
	}

	runner := &Runner{options: options}
	runner.hasStdin = false

	err := runner.validateOptions()
	require.NoError(t, err)
	assert.True(t, options.CTLogs)
}

func Test_CTLogsModeWithAllProbes(t *testing.T) {
	// Test that CT logs mode works with various probe combinations
	testCases := []struct {
		name   string
		probes func(*clients.Options)
	}{
		{
			name: "SelfSigned probe",
			probes: func(o *clients.Options) {
				o.SelfSigned = true
			},
		},
		{
			name: "Wildcard probe",
			probes: func(o *clients.Options) {
				o.WildcardCertCheck = true
			},
		},
		{
			name: "Expired probe",
			probes: func(o *clients.Options) {
				o.Expired = true
			},
		},
		{
			name: "Multiple probes",
			probes: func(o *clients.Options) {
				o.SelfSigned = true
				o.WildcardCertCheck = true
				o.Expired = true
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			options := &clients.Options{
				CTLogs: true,
			}

			tc.probes(options)

			runner := &Runner{options: options}
			runner.hasStdin = false

			err := runner.validateOptions()
			require.NoError(t, err)
			assert.True(t, options.CTLogs)
		})
	}
}

func Test_CTLogsModeOutputOptions(t *testing.T) {
	// Test that CT logs mode works with various output options
	testCases := []struct {
		name   string
		output func(*clients.Options)
	}{
		{
			name: "JSON output",
			output: func(o *clients.Options) {
				o.JSON = true
			},
		},
		{
			name: "Verbose output",
			output: func(o *clients.Options) {
				o.Verbose = true
			},
		},
		{
			name: "Silent output",
			output: func(o *clients.Options) {
				o.Silent = true
			},
		},
		{
			name: "Certificate output",
			output: func(o *clients.Options) {
				o.Cert = true
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			options := &clients.Options{
				CTLogs: true,
			}

			tc.output(options)

			runner := &Runner{options: options}
			runner.hasStdin = false

			err := runner.validateOptions()
			require.NoError(t, err)
			assert.True(t, options.CTLogs)
		})
	}
}

// Test_CommaSeparatedInputList_normalizeAndQueueInputs verifies that comma-separated
// targets on a single line in an input file (-l) are split and queued individually,
// matching the behaviour of the -u flag (#859).
func Test_CommaSeparatedInputList_normalizeAndQueueInputs(t *testing.T) {
	// Write a temporary file with comma-separated entries on a single line.
	f, err := os.CreateTemp("", "tlsx-test-*.txt")
	require.NoError(t, err)
	defer os.Remove(f.Name()) //nolint:errcheck

	_, err = f.WriteString("example.com,scanme.sh\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())

	options := &clients.Options{
		Ports:     []string{"443"},
		InputList: f.Name(),
	}
	runner := &Runner{options: options}
	runner.hasStdin = false

	inputs := make(chan taskInput, 10)
	err = runner.normalizeAndQueueInputs(inputs)
	require.NoError(t, err)
	close(inputs)

	var hosts []string
	for task := range inputs {
		hosts = append(hosts, task.host)
	}

	assert.Contains(t, hosts, "example.com", "first comma-separated host should be queued")
	assert.Contains(t, hosts, "scanme.sh", "second comma-separated host should be queued")
	assert.Len(t, hosts, 2, "exactly two hosts should be queued from a single comma-separated line")
}

// Test_TLSGroupsRequireCTLS ensures CLI validation rejects tls-groups with any
// scan mode other than ctls, including modes forced by other options.
func Test_TLSGroupsRequireCTLS(t *testing.T) {
	for mode, wantErr := range map[string]bool{"auto": true, "ztls": true, "openssl": true, "ctls": false} {
		options := &clients.Options{Inputs: []string{"example.com"}, ScanMode: mode, TLSGroups: []string{"X25519"}}
		runner := &Runner{options: options, hasStdinSet: true}
		err := runner.validateOptions()
		if wantErr {
			require.Error(t, err, mode)
		} else {
			require.NoError(t, err, mode)
		}
	}

	// -quic forces ctls, so tls-groups must pass validation under the default
	// auto scan mode before workers call tlsx.New.
	for _, mode := range []string{"auto", ""} {
		options := &clients.Options{Inputs: []string{"example.com"}, ScanMode: mode, QUIC: true, TLSGroups: []string{"CurveP256"}}
		runner := &Runner{options: options, hasStdinSet: true}
		require.NoError(t, runner.validateOptions(), mode)
		require.Equal(t, "ctls", options.ScanMode, mode)
	}

	// the runner forces ztls for these flags, so the error must name the flag
	// the user set and not a scan mode they never chose
	for name, options := range map[string]*clients.Options{
		"pre-handshake": {CertsOnly: true, ScanMode: "auto"},
		"ja3":           {Ja3: true, ScanMode: "auto"},
		"ja3s":          {Ja3s: true, ScanMode: "ctls"},
	} {
		options.Inputs = []string{"example.com"}
		options.QUIC = true
		runner := &Runner{options: options, hasStdinSet: true}
		err := runner.validateOptions()
		require.ErrorContains(t, err, name+" is not supported with quic", name)
		require.NotContains(t, err.Error(), "ztls", name)
	}

	// quic accepts only ctls, auto or the empty default
	for _, mode := range []string{"ztls", "openssl", "ctlz"} {
		options := &clients.Options{Inputs: []string{"example.com"}, ScanMode: mode, QUIC: true}
		runner := &Runner{options: options, hasStdinSet: true}
		require.Error(t, runner.validateOptions(), mode)
	}

	// ja3 forces ztls, which cannot honor tls-groups
	options := &clients.Options{Inputs: []string{"example.com"}, ScanMode: "ctls", Ja3: true, TLSGroups: []string{"X25519"}}
	runner := &Runner{options: options, hasStdinSet: true}
	require.Error(t, runner.validateOptions())
}

func Test_InputIPv6_processInputItem(t *testing.T) {
	options := &clients.Options{
		Ports: []string{"443"},
	}
	runner := &Runner{options: options}

	tests := []struct {
		input    string
		expected taskInput
	}{
		{input: "2001:db8::1", expected: taskInput{host: "2001:db8::1", port: "443"}},
		{input: "[2001:db8::1]", expected: taskInput{host: "2001:db8::1", port: "443"}},
		{input: "[2001:db8::1]:8443", expected: taskInput{host: "2001:db8::1", port: "8443"}},
		{input: "https://[2001:db8::1]", expected: taskInput{host: "2001:db8::1", port: "443"}},
		{input: "https://[2001:db8::1]:8443/path", expected: taskInput{host: "2001:db8::1", port: "8443"}},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			inputs := make(chan taskInput)
			go func() {
				runner.processInputItem(tt.input, inputs)
				defer close(inputs)
			}()
			var got []taskInput
			for task := range inputs {
				got = append(got, task)
			}
			require.ElementsMatch(t, []taskInput{tt.expected}, got, "could not get correct taskInputs")
		})
	}
}

func Test_InputPathAndSpaces_processInputItem(t *testing.T) {
	cases := map[string][]taskInput{
		"example.com/":                    {{host: "example.com", port: "443"}},
		"example.com/login?next=/":        {{host: "example.com", port: "443"}},
		"example.com:8443/path":           {{host: "example.com", port: "8443"}},
		" example.com ":                   {{host: "example.com", port: "443"}},
		"https://example.com:8443/a#frag": {{host: "example.com", port: "8443"}},
		"http://":                         nil,
		"http://[bad":                     nil,
	}
	for input, expected := range cases {
		runner := &Runner{options: &clients.Options{Ports: []string{"443"}}}
		inputs := make(chan taskInput, 4)
		runner.processInputItem(input, inputs)
		close(inputs)
		var got []taskInput
		for task := range inputs {
			got = append(got, task)
		}
		require.ElementsMatch(t, expected, got, input)
	}
}

func Test_InputPaddedCIDR_processInputItem(t *testing.T) {
	runner := &Runner{options: &clients.Options{Ports: []string{"443"}}}
	inputs := make(chan taskInput)
	go func() {
		defer close(inputs)
		runner.processInputItem(" 10.0.0.0/30 ", inputs)
	}()
	var got []taskInput
	for task := range inputs {
		got = append(got, task)
	}
	expected := []taskInput{{host: "10.0.0.0", port: "443"}, {host: "10.0.0.1", port: "443"}, {host: "10.0.0.2", port: "443"}, {host: "10.0.0.3", port: "443"}}
	require.ElementsMatch(t, expected, got)
}

func TestValidateOptionsRejectsInvalidPorts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ports   []string
		wantErr bool
	}{
		{"default", nil, false},
		{"single", []string{"443"}, false},
		{"multiple", []string{"443", "8443", "1", "65535"}, false},
		{"zero", []string{"0"}, true},
		{"too large", []string{"65536"}, true},
		{"not a number", []string{"abc"}, true},
		{"range not supported", []string{"443-8443"}, true},
		{"empty entry", []string{""}, true},
		{"negative", []string{"-1"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := &clients.Options{Inputs: []string{"example.com"}, Ports: tc.ports}
			runner := &Runner{options: options}
			runner.hasStdinSet = true
			runner.hasStdin = false
			err := runner.validateOptions()
			if tc.wantErr && err == nil {
				t.Fatalf("expected an error for ports %v", tc.ports)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for ports %v: %v", tc.ports, err)
			}
		})
	}
}

func TestValidateOptionsRejectsInvalidIPVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		v       []string
		wantErr bool
	}{
		{"default", nil, false},
		{"4", []string{"4"}, false},
		{"both", []string{"4", "6"}, false},
		{"bogus", []string{"5"}, true},
		{"word", []string{"ipv4"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := &clients.Options{Inputs: []string{"example.com"}}
			options.IPVersion = tc.v
			runner := &Runner{options: options}
			runner.hasStdinSet = true
			err := runner.validateOptions()
			if tc.wantErr != (err != nil) {
				t.Fatalf("ip versions %v: err=%v wantErr=%v", tc.v, err, tc.wantErr)
			}
		})
	}
}

func TestValidateOptionsStartTLS(t *testing.T) {
	tests := []struct {
		name            string
		options         clients.Options
		wantErr         string
		wantProtocol    string
		wantConcurrency int
	}{
		{"unset keeps the default concurrency", clients.Options{}, "", "", 10},
		{"lowers the default concurrency", clients.Options{StartTLS: "SMTP"}, "", "smtp", 3},
		{"keeps an explicit concurrency", clients.Options{StartTLS: "imap", CipherConcurrency: 8}, "", "imap", 8},
		{"rejects an unknown protocol", clients.Options{StartTLS: "xmpp"}, `unsupported protocol "xmpp"`, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			options := tc.options
			options.Inputs = []string{"example.com"}
			runner := &Runner{options: &options}

			err := runner.validateOptions()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantProtocol, options.StartTLS)
			require.Equal(t, tc.wantConcurrency, options.CipherConcurrency)
		})
	}
}
