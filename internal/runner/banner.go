package runner

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/starttls"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	updateutils "github.com/projectdiscovery/utils/update"
)

var banner = fmt.Sprintf(`  

  _____ _    _____  __
 |_   _| |  / __\ \/ /
   | | | |__\__ \>  < 
   |_| |____|___/_/\_\	%s
`, version)

const version = "v1.6.0"

// isValidPort reports whether port is a single TCP port number. A bad value
// used to be dropped per host in the dial path, so "-p 443-" or "-p abc"
// silently scanned nothing.
func isValidPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// validateOptions validates the provided options for crawler
func (r *Runner) validateOptions() error {
	// Only call fileutil.HasStdin() if hasStdin hasn't been manually set
	// This allows tests to properly simulate stdin behavior
	if !r.hasStdinSet {
		r.hasStdin = fileutil.HasStdin()
	}

	if r.options.Retries == 0 {
		r.options.Retries = 1
	}
	if r.options.Concurrency <= 0 {
		r.options.Concurrency = 300
	}
	if r.options.Timeout <= 0 {
		r.options.Timeout = 5
	}
	switch r.options.ScanMode {
	case "", "ctls", "ztls", "openssl", "auto":
	default:
		return errkit.Newf("scan mode %v not supported (supported: ctls, ztls, openssl, auto)", r.options.ScanMode)
	}
	if r.options.StartTLS != "" {
		protocol, err := starttls.Parse(r.options.StartTLS)
		if err != nil {
			return err
		}
		r.options.StartTLS = string(protocol)
	}
	if r.options.CipherConcurrency <= 0 {
		r.options.CipherConcurrency = 10
		if r.options.StartTLS != "" {
			r.options.CipherConcurrency = starttls.EnumConcurrency
		}
	}
	probeSpecified := r.options.SO || r.options.TLSVersion || r.options.Cipher || r.options.Expired || r.options.SelfSigned || r.options.Hash != "" || r.options.Jarm || r.options.MisMatched || r.options.Revoked || r.options.WildcardCertCheck
	if r.options.RespOnly && probeSpecified {
		return errkit.New("resp-only flag can only be used with san and cn flags")
	}
	if (r.options.SAN || r.options.CN) && probeSpecified {
		return errkit.New("san or cn flag cannot be used with other probes")
	}

	// Enable CT logs mode by default if no input is provided
	if !r.options.CTLogs && !r.hasStdin && len(r.options.Inputs) == 0 && r.options.InputList == "" {
		r.options.CTLogs = true
		r.options.SAN = true // Enable SAN by default in CT logs mode
	}

	// Check if we still have no input after auto-enabling CT logs
	if !r.options.CTLogs && !r.hasStdin && len(r.options.Inputs) == 0 && r.options.InputList == "" {
		return errkit.New("no input provided for enumeration")
	}

	if len(r.options.Ports) == 0 {
		// Append port 443 for default ports
		r.options.Ports = append(r.options.Ports, "443")
	}
	for _, v := range r.options.IPVersion {
		if v != "4" && v != "6" {
			return errkit.Newf("invalid ip-version %q (expected 4 or 6)", v)
		}
	}
	for _, port := range r.options.Ports {
		if !isValidPort(port) {
			return errkit.Newf("invalid port %q (expected a number between 1 and 65535)", port)
		}
	}
	if r.options.QUIC {
		// before ztls is forced below, so the error names the flag that was set
		if err := tlsx.ValidateQUIC(r.options); err != nil {
			return err
		}
	}
	var resolvers []string
	for _, entry := range r.options.Resolvers {
		// comment stripping cuts a path at its first '#', so a list file name
		// that carries one is checked as written
		if isHashedResolverFilePath(entry) {
			return errkit.Newf("could not read resolvers file %q", strings.TrimSpace(entry))
		}
		resolver := normalizeResolverEntry(entry)
		if resolver == "" {
			continue
		}
		// -r takes a file or a comma separated list, so a path that could not
		// be read arrives here as the path itself
		if isResolverFilePath(resolver) {
			return errkit.Newf("could not read resolvers file %q", resolver)
		}
		if !isValidResolver(resolver) {
			return errkit.Newf("invalid resolver %q (expected an ip, ip:port, host:port, or a udp:, tcp:, dot: or doh: value)", resolver)
		}
		resolvers = append(resolvers, resolver)
	}
	if len(r.options.Resolvers) > 0 {
		if len(resolvers) == 0 {
			return errkit.New("resolvers requires at least one resolver")
		}
		// the dialer reads entries as written, so it gets the normalized ones
		r.options.Resolvers = resolvers
	}
	if r.options.CertsOnly && (r.options.ScanMode != "ztls" && r.options.ScanMode != "auto") {
		return errkit.New("scan-mode must be ztls or auto with certs-only option")
	}
	if r.options.CertsOnly || r.options.Ja3 || r.options.Ja3s {
		r.options.ScanMode = "ztls" // force setting ztls when using certs-only
	}
	if r.options.QUIC {
		switch r.options.ScanMode {
		case "", "auto":
			r.options.ScanMode = "ctls"
		case "ztls", "openssl":
			return errkit.Newf("quic is only supported with ctls scan mode, got %v", r.options.ScanMode)
		}
	}
	if len(r.options.TLSGroups) > 0 && r.options.ScanMode != "ctls" {
		return errkit.New("tls-groups can only be used with ctls scan mode (-sm ctls)")
	}
	if r.options.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	}

	if r.options.Jarm && r.options.Delay != "" {
		gologger.Info().Label("WRN").Msg("Using connection pooling for jarm hash calculation, delay will not work as expected")
	}
	return nil
}

// showBanner is used to show the banner to the user
func showBanner() {
	gologger.Print().Msgf("%s\n", banner)
	gologger.Print().Msgf("\t\tprojectdiscovery.io\n\n")
}

// GetUpdateCallback returns a callback function that updates tlsx
func GetUpdateCallback() func() {
	return func() {
		showBanner()
		updateutils.GetUpdateToolCallback("tlsx", version)()
	}
}
