package main

import (
	"flag"
	"os"
	"slices"
	"strings"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/internal/runner"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/starttls"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	"github.com/projectdiscovery/utils/errkit"
	errorutils "github.com/projectdiscovery/utils/errors" //nolint
	fileutil "github.com/projectdiscovery/utils/file"
)

var (
	cfgFile        string
	options        = &clients.Options{}
	runHealthCheck = func(flagSet *goflags.FlagSet) {
		gologger.Print().Msgf("%s\n", runner.DoHealthCheck(flagSet))
		os.Exit(0)
	}
)

func main() {
	if err := process(); err != nil {
		gologger.Fatal().Msgf("%s", err)
	}
}

func process() error {
	if err := readFlags(); err != nil {
		return errkit.Wrapf(err, "could not read flags")
	}
	runner, err := runner.New(options)
	if err != nil {
		return errkit.Wrapf(err, "could not create runner")
	}
	if runner == nil {
		return nil
	}
	// Close the runner whatever the scan did, so a failure still flushes and
	// releases what the run opened.
	executeErr := runner.Execute()
	if closeErr := runner.Close(); closeErr != nil && executeErr == nil {
		return errkit.Wrapf(closeErr, "could not close runner")
	}
	if executeErr != nil {
		return errkit.Wrapf(executeErr, "could not execute runner")
	}
	return nil
}

func readFlags(args ...string) error {
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(`TLSX is a tls data gathering and analysis toolkit.`)

	flagSet.CreateGroup("input", "Input",
		flagSet.StringSliceVarP(&options.Inputs, "host", "u", nil, "target host to scan (-u INPUT1,INPUT2)", goflags.CommaSeparatedStringSliceOptions),
		flagSet.StringVarP(&options.InputList, "list", "l", "", "target list to scan (-l INPUT_FILE)"),
		flagSet.StringSliceVarP(&options.Ports, "port", "p", nil, "target port to connect (default 443)", goflags.FileCommaSeparatedStringSliceOptions),
	)

	availableScanModes := []string{"ctls", "ztls"}
	if openssl.IsAvailable() {
		availableScanModes = append(availableScanModes, "openssl")
	}
	availableScanModes = append(availableScanModes, "auto")

	flagSet.CreateGroup("scan-mode", "Scan-Mode",
		flagSet.StringVarP(&options.ScanMode, "scan-mode", "sm", "auto", "tls connection mode to use ("+strings.Join(availableScanModes, ", ")+")"),
		flagSet.StringVar(&options.StartTLS, "starttls", "", "plaintext protocol to upgrade with starttls before the tls handshake ("+starttls.Names()+")"),
		flagSet.BoolVar(&options.QUIC, "quic", false, "scan tls over quic (udp) instead of tcp, as used by http/3 (ctls scan mode)"),
		flagSet.BoolVarP(&options.CertsOnly, "pre-handshake", "ps", false, "enable pre-handshake tls connection (early termination) using ztls"),
		flagSet.BoolVarP(&options.ScanAllIPs, "scan-all-ips", "sa", false, "scan all ips for a host (default false)"),
		flagSet.StringSliceVarP(&options.IPVersion, "ip-version", "iv", nil, "ip version to use (4, 6) (default 4)", goflags.NormalizedStringSliceOptions),
	)

	flagSet.CreateGroup("probes", "Probes",
		flagSet.BoolVar(&options.SAN, "san", false, "display subject alternative names"),
		flagSet.BoolVar(&options.CN, "cn", false, "display subject common names"),
		flagSet.BoolVar(&options.SO, "so", false, "display subject organization name"),
		flagSet.BoolVarP(&options.TLSVersion, "tls-version", "tv", false, "display used tls version"),
		flagSet.BoolVarP(&options.NegotiatedProtocol, "negotiated-protocol", "np", false, "display the application protocol negotiated with ALPN"),
		flagSet.BoolVarP(&options.PostQuantum, "post-quantum", "pq", false, "display post-quantum readiness of the key exchange and certificate (pq, hybrid, classical)"),
		flagSet.BoolVar(&options.Cipher, "cipher", false, "display used cipher"),
		flagSet.StringVar(&options.Hash, "hash", "", "display certificate fingerprint hashes (md5,sha1,sha256)"),
		flagSet.BoolVar(&options.Jarm, "jarm", false, "display jarm fingerprint hash"),
		flagSet.BoolVar(&options.Ja3, "ja3", false, "display ja3 fingerprint hash (using ztls)"),
		flagSet.BoolVar(&options.Ja3s, "ja3s", false, "display ja3s fingerprint hash (using ztls)"),
		flagSet.BoolVarP(&options.WildcardCertCheck, "wildcard-cert", "wc", false, "display host with wildcard ssl certificate"),
		flagSet.BoolVarP(&options.ProbeStatus, "probe-status", "tps", false, "display tls probe status"),
		flagSet.BoolVarP(&options.TlsVersionsEnum, "version-enum", "ve", false, "enumerate and display supported tls versions"),
		flagSet.BoolVarP(&options.TlsCiphersEnum, "cipher-enum", "ce", false, "enumerate and display supported cipher"),
		flagSet.BoolVarP(&options.TlsGroupsEnum, "group-enum", "ge", false, "enumerate and display supported key exchange groups (ctls, auto scan mode)"),
		flagSet.EnumSliceVarP(&options.TLsCipherLevel, "cipher-type", "ct", []goflags.EnumVariable{goflags.EnumVariable(0)}, "ciphers types to enumerate. possible values: all/secure/insecure/weak (comma-separated)", goflags.AllowdTypes{
			"all":      goflags.EnumVariable(clients.All),
			"weak":     goflags.EnumVariable(clients.Weak),
			"insecure": goflags.EnumVariable(clients.Insecure),
			"secure":   goflags.EnumVariable(clients.Secure),
		}),
		flagSet.BoolVarP(&options.ClientHello, "client-hello", "ch", false, "include client hello in json output (ztls mode only)"),
		flagSet.BoolVarP(&options.ServerHello, "server-hello", "sh", false, "include server hello in json output (ztls mode only)"),
		flagSet.BoolVarP(&options.Serial, "serial", "se", false, "display certificate serial number"),
	)

	flagSet.CreateGroup("ctlogs", "Certificate Transparency Logs",
		flagSet.BoolVarP(&options.CTLogs, "ct-logs", "ctl", false, "enable certificate transparency logs streaming mode"),
		flagSet.BoolVarP(&options.CTLBeginning, "ctl-beginning", "cb", false, "start streaming each CT log from index 0"),
		flagSet.StringSliceVarP(&options.CTLIndex, "ctl-index", "cti", nil, "custom start index per log using source ID: <sourceID>=<index> (e.g. google_xenon2025h2=12345)", goflags.NormalizedStringSliceOptions),
	)

	flagSet.CreateGroup("misconfigurations", "Misconfigurations",
		flagSet.BoolVarP(&options.Expired, "expired", "ex", false, "display host with host expired certificate"),
		flagSet.BoolVarP(&options.SelfSigned, "self-signed", "ss", false, "display host with self-signed certificate"),
		flagSet.BoolVarP(&options.MisMatched, "mismatched", "mm", false, "display host with mismatched certificate"),
		flagSet.BoolVarP(&options.Revoked, "revoked", "re", false, "display host with revoked certificate (warning: downloads full CRLs/OCSP per cert; high memory/network cost at scale — off by default)"),
		flagSet.BoolVarP(&options.Untrusted, "untrusted", "un", false, "display host with untrusted certificate"),
	)

	flagSet.CreateGroup("configs", "Configurations",
		flagSet.StringVar(&cfgFile, "config", "", "path to the tlsx configuration file"),
		flagSet.StringSliceVarP(&options.Resolvers, "resolvers", "r", nil, "list of resolvers to use", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringVarP(&options.CACertificate, "cacert", "cc", "", "client certificate authority file"),
		flagSet.StringSliceVarP(&options.Ciphers, "cipher-input", "ci", nil, "ciphers to use with tls connection", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&options.TLSGroups, "tls-groups", "tg", nil, "key exchange groups to offer, ctls scan mode only ("+strings.Join(tls.SupportedTLSGroups, ",")+")", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringSliceVar(&options.ALPN, "alpn", nil, "application protocols to offer with ALPN, ctls and ztls scan modes (e.g. h2,http/1.1)", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringSliceVar(&options.ServerName, "sni", nil, "tls sni hostname to use", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.BoolVarP(&options.RandomForEmptyServerName, "random-sni", "rs", false, "use random sni when empty"),
		flagSet.BoolVarP(&options.ReversePtrSNI, "rev-ptr-sni", "rps", false, "perform reverse PTR to retrieve SNI from IP"),
		flagSet.StringVar(&options.MinVersion, "min-version", "", "minimum tls version to accept (ssl30,tls10,tls11,tls12,tls13)"),
		flagSet.StringVar(&options.MaxVersion, "max-version", "", "maximum tls version to accept (ssl30,tls10,tls11,tls12,tls13)"),
		flagSet.BoolVarP(&options.Cert, "certificate", "cert", false, "include certificates in json output (PEM format)"),
		flagSet.BoolVarP(&options.TLSChain, "tls-chain", "tc", false, "include certificates chain in json output"),
		flagSet.BoolVarP(&options.VerifyServerCertificate, "verify-cert", "vc", false, "enable verification of server certificate"),
		flagSet.StringVarP(&options.OpenSSLBinary, "openssl-binary", "ob", "", "OpenSSL Binary Path"),
		flagSet.BoolVarP(&options.HardFail, "hardfail", "hf", false, "treat revocation check errors as revoked (requires -revoked)"),
		flagSet.StringVar(&options.Proxy, "proxy", "", "socks5 proxy to use for tlsx"),
	)

	flagSet.CreateGroup("optimizations", "Optimizations",
		flagSet.IntVarP(&options.Concurrency, "concurrency", "c", 300, "number of concurrent threads to process"),
		flagSet.IntVarP(&options.CipherConcurrency, "cipher-concurrency", "cec", 0, "cipher enum concurrency for each target (0 = 10, or 3 with -starttls)"),
		flagSet.IntVar(&options.Timeout, "timeout", 5, "tls connection timeout in seconds"),
		flagSet.IntVar(&options.Retries, "retry", 3, "number of retries to perform for failures"),
		flagSet.StringVar(&options.Delay, "delay", "", "duration to wait between each connection per thread (eg: 200ms, 1s)"),
	)

	flagSet.CreateGroup("update", "Update",
		flagSet.CallbackVarP(runner.GetUpdateCallback(), "update", "up", "update tlsx to latest version"),
		flagSet.BoolVarP(&options.DisableUpdateCheck, "disable-update-check", "duc", false, "disable automatic tlsx update check"),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&options.OutputFile, "output", "o", "", "file to write output to"),
		flagSet.BoolVarP(&options.JSON, "json", "j", false, "display json format output"),
		flagSet.BoolVar(&options.DisplayDns, "dns", false, "display unique hostname from SSL certificate response"),
		flagSet.BoolVarP(&options.RespOnly, "resp-only", "ro", false, "display tls response only"),
		flagSet.BoolVar(&options.Silent, "silent", false, "display silent output"),
		flagSet.BoolVarP(&options.NoColor, "no-color", "nc", false, "disable colors in cli output"),
		flagSet.BoolVarP(&options.Verbose, "verbose", "v", false, "display verbose output"),
		flagSet.BoolVar(&options.Version, "version", false, "display project version"),
	)

	flagSet.CreateGroup("pdcp", "PDCP",
		flagSet.BoolVarP(&options.Dashboard, "dashboard", "pd", false, "upload or view output in the PDCP UI dashboard"),
		flagSet.StringVarP(&options.DashboardUpload, "dashboard-upload", "pdu", "", "upload tlsx output file (JSONL format) to the PDCP UI dashboard"),
		flagSet.StringVarP(&options.PDCPAPIKey, "auth", "", "", "PDCP API key for authentication"),
		flagSet.StringVarP(&options.PDCPTeamID, "team-id", "tid", "", "upload asset results to a specified team ID"),
		flagSet.StringVarP(&options.PDCPAssetID, "asset-id", "aid", "", "upload new assets to an existing asset ID"),
		flagSet.StringVarP(&options.PDCPAssetName, "asset-name", "aname", "", "asset group name"),
	)

	flagSet.CreateGroup("debug", "Debug",
		flagSet.BoolVarP(&options.HealthCheck, "hc", "health-check", false, "run diagnostic check up"),
	)

	err := flagSet.Parse(args...)
	if err != nil {
		return errkit.Wrapf(err, "could not parse flags")
	}
	if err := validateTLSGroupsFlag(flagSet, options.TLSGroups); err != nil {
		return err
	}
	if err := validateResolversFlag(flagSet, options.Resolvers); err != nil {
		return err
	}

	if options.HealthCheck {
		runHealthCheck(flagSet)
		return nil
	}

	// Merge the config file before health check, input checks, and CT logs
	// defaults so options set via -config take effect before those checks.
	if cfgFile != "" {
		if err := flagSet.MergeConfigFile(cfgFile); err != nil {
			return errkit.Wrapf(err, "could not read config file")
		}
	}

	if options.HealthCheck {
		runHealthCheck(flagSet)
		return nil
	}

	hasStdin := fileutil.HasStdin()

	// Validation: CT logs mode and input mode cannot be used together
	if options.CTLogs && (len(options.Inputs) > 0 || options.InputList != "" || hasStdin) {
		return errorutils.NewWithTag("flags", "CT logs mode (-ctl) and input mode (-u/-l/stdin) cannot be used together.") //nolint
	}

	// Enable CT logs mode by default if no input is provided
	if len(options.Inputs) == 0 && options.InputList == "" && !hasStdin {
		options.CTLogs = true
	}

	// Enable SAN by default when CT logs mode is active
	if options.CTLogs {
		options.SAN = true
	}

	// Validated after the config file is merged so that -hash, -min-version,
	// and -max-version coming from -config are checked as well.
	if err := validateHashFlag(options.Hash); err != nil {
		return err
	}
	if err := validateTLSVersionFlag(options.MinVersion, options.MaxVersion); err != nil {
		return err
	}
	return nil
}

func init() {
	// Feature: Debug Mode
	// Errors will include stacktrace when debug mode is enabled
	if os.Getenv("DEBUG") != "" {
		errkit.EnableTrace = true
	}
}

// supportedTLSVersions lists the values -min-version and -max-version accept,
// ordered from oldest to newest so a min/max pair can be compared.
var supportedTLSVersions = []string{"ssl30", "tls10", "tls11", "tls12", "tls13"}

// validateTLSVersionFlag rejects unknown -min-version/-max-version values and a
// minimum above the maximum. Unknown values used to fail per host deep in the
// connect path, where the error was swallowed as a failed probe, so a typo made
// the whole scan silently return nothing.
func validateTLSVersionFlag(minVersion, maxVersion string) error {
	indexOf := func(version string) int {
		for i, supported := range supportedTLSVersions {
			if supported == version {
				return i
			}
		}
		return -1
	}
	minIndex, maxIndex := -1, -1
	if minVersion != "" {
		if minIndex = indexOf(minVersion); minIndex < 0 {
			return errkit.Newf("min-version: unsupported version %q (supported: %s)", minVersion, strings.Join(supportedTLSVersions, ","))
		}
	}
	if maxVersion != "" {
		if maxIndex = indexOf(maxVersion); maxIndex < 0 {
			return errkit.Newf("max-version: unsupported version %q (supported: %s)", maxVersion, strings.Join(supportedTLSVersions, ","))
		}
	}
	if minIndex >= 0 && maxIndex >= 0 && minIndex > maxIndex {
		return errkit.Newf("min-version %q is newer than max-version %q", minVersion, maxVersion)
	}
	return nil
}

// supportedHashAlgorithms lists the certificate hashes that -hash can print.
var supportedHashAlgorithms = []string{"md5", "sha1", "sha256"}

// validateHashFlag rejects -hash values that the text writer cannot resolve.
// An unknown algorithm used to be skipped while still emitting its brackets, so
// "-hash foo" printed an empty "[]" next to the host, which reads like a missing
// fingerprint rather than a typo.
func validateHashFlag(hashOption string) error {
	if hashOption == "" {
		return nil
	}
	for _, algorithm := range strings.Split(hashOption, ",") {
		if !slices.Contains(supportedHashAlgorithms, algorithm) {
			return errkit.Newf("hash: unsupported algorithm %q (supported: %s)", algorithm, strings.Join(supportedHashAlgorithms, ","))
		}
	}
	return nil
}

// validateResolversFlag rejects an explicitly supplied -r value that parses to
// no resolvers (e.g. an empty file or a value made of commas), which would
// otherwise silently fall back to the default resolvers.
func validateResolversFlag(flagSet *goflags.FlagSet, resolvers []string) error {
	if len(resolvers) > 0 {
		return nil
	}
	var supplied bool
	flagSet.CommandLine.Visit(func(f *flag.Flag) {
		if f.Name == "resolvers" || f.Name == "r" {
			supplied = true
		}
	})
	if supplied {
		return errkit.New("resolvers requires at least one resolver")
	}
	return nil
}

// validateTLSGroupsFlag rejects an explicitly supplied -tls-groups value that
// parses to no groups (e.g. an empty string or only commas), which would
// otherwise silently fall back to an unrestricted handshake with the
// default groups.
func validateTLSGroupsFlag(flagSet *goflags.FlagSet, groups []string) error {
	var supplied bool
	flagSet.CommandLine.Visit(func(f *flag.Flag) {
		if f.Name == "tls-groups" || f.Name == "tg" {
			supplied = true
		}
	})
	if supplied && len(groups) == 0 {
		return errkit.New("tls-groups requires at least one group (" + strings.Join(tls.SupportedTLSGroups, ",") + ")")
	}
	return nil
}
