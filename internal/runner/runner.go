package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/x509"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/tlsx/internal/pdcp"
	"github.com/projectdiscovery/tlsx/pkg/ctlogs"
	"github.com/projectdiscovery/tlsx/pkg/output"
	"github.com/projectdiscovery/tlsx/pkg/output/stats"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/openssl"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/projectdiscovery/utils/errkit" //nolint
	iputil "github.com/projectdiscovery/utils/ip"
	sliceutil "github.com/projectdiscovery/utils/slice"
	updateutils "github.com/projectdiscovery/utils/update"
	"golang.org/x/net/proxy"
)

// Runner is a client for running the enumeration process
type Runner struct {
	hasStdin     bool
	hasStdinSet  bool // Track if hasStdin was manually set (for tests)
	outputWriter output.Writer
	fastDialer   *fastdialer.Dialer
	options      *clients.Options
	dnsclient    *dnsx.DNSX
	ptrclient    *dnsx.DNSX // set only with -rev-ptr-sni
	pdcpWriter   uploadCloser
	proxyClient  *http.Client
}

// New creates a new runner from provided configuration options
func New(options *clients.Options) (*Runner, error) {
	// Disable coloring of log output if asked by user
	if options.NoColor {
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	}
	if options.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	}
	if options.OpenSSLBinary != "" {
		openssl.UseOpenSSLBinary(options.OpenSSLBinary)
	}
	if options.TlsCiphersEnum {
		// cipher enumeration requires tls versions
		options.TlsVersionsEnum = true
	}
	showBanner()

	if options.Version {
		gologger.Info().Msgf("Current version: %s", version)
		return nil, nil
	}

	runner := &Runner{options: options}
	if err := runner.validateOptions(); err != nil {
		return nil, errkit.Wrap(err, "could not validate options")
	}

	dialerTimeout := time.Duration(options.Timeout) * time.Second

	var proxyDialer *proxy.Dialer
	if options.Proxy != "" {
		proxyURL, err := url.Parse(options.Proxy)
		if err != nil {
			return nil, errkit.Wrap(err, "could not parse proxy")
		}
		dialer, err := proxy.FromURL(proxyURL, &net.Dialer{
			Timeout: dialerTimeout,
		})
		if err != nil {
			return nil, errkit.Wrap(err, "could not create proxy dialer")
		}
		proxyDialer = &dialer
	}

	dialerOpts := fastdialer.DefaultOptions
	dialerOpts.WithDialerHistory = true
	dialerOpts.MaxRetries = 3
	dialerOpts.DialerTimeout = dialerTimeout
	if proxyDialer != nil {
		dialerOpts.ProxyDialer = proxyDialer
	}
	if len(options.Resolvers) > 0 {
		dialerOpts.BaseResolvers = options.Resolvers
	}
	fastDialer, err := fastdialer.NewDialer(dialerOpts)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create dialer")
	}
	runner.fastDialer = fastDialer
	runner.options.Fastdialer = fastDialer

	// the version check and the cloud upload are not scans, but they leave from
	// this machine too, so a scan behind -proxy keeps them on the proxy
	if options.Proxy != "" {
		// the idle timeout is the one the upload's previous default transport
		// had, so a scan that is done does not keep proxied sockets around
		runner.proxyClient = &http.Client{Transport: &http.Transport{
			DialContext:     fastDialer.Dial,
			IdleConnTimeout: 90 * time.Second,
		}}
	}
	proxyClient := runner.proxyClient

	if !options.DisableUpdateCheck {
		checkVersion(proxyClient, options.Verbose)
	}

	dnsOptions := dnsx.DefaultOptions
	dnsOptions.MaxRetries = runner.options.Retries
	dnsOptions.Hostsfile = true
	if len(options.Resolvers) > 0 {
		dnsOptions.BaseResolvers = options.Resolvers
	}
	if sliceutil.Contains(options.IPVersion, "6") {
		dnsOptions.QuestionTypes = append(dnsOptions.QuestionTypes, dns.TypeAAAA)
	}
	dnsclient, err := dnsx.New(dnsOptions)
	if err != nil {
		return nil, err
	}
	runner.dnsclient = dnsclient

	if options.ReversePtrSNI {
		ptrOptions := dnsOptions
		ptrOptions.QuestionTypes = []uint16{dns.TypePTR}
		ptrclient, err := dnsx.New(ptrOptions)
		if err != nil {
			return nil, err
		}
		runner.ptrclient = ptrclient
	}

	outputWriter, err := output.New(options)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create output writer")
	}
	runner.outputWriter = outputWriter

	// Initialize PDCP upload writer if dashboard is enabled
	if options.Dashboard {
		handler := pdcpauth.PDCPCredHandler{}
		creds, err := handler.GetCreds()
		if err != nil {
			if options.Verbose {
				gologger.Warning().Msgf("Could not get PDCP credentials: %s", err)
			}
		} else {
			ctx := context.Background()
			pdcpWriter, err := pdcp.NewUploadWriterCallback(ctx, creds, proxyClient)
			if err != nil {
				if options.Verbose {
					gologger.Warning().Msgf("Could not initialize PDCP upload writer: %s", err)
				}
			} else {
				if options.PDCPAssetID != "" {
					if err := pdcpWriter.SetAssetID(options.PDCPAssetID); err != nil {
						gologger.Warning().Msgf("Invalid asset ID: %s", err)
					}
				}
				if options.PDCPAssetName != "" {
					pdcpWriter.SetAssetGroupName(options.PDCPAssetName)
				}
				if options.PDCPTeamID != "" {
					pdcpWriter.SetTeamID(options.PDCPTeamID)
				}
				runner.pdcpWriter = pdcpWriter
			}
		}
	}

	if options.TlsCiphersEnum && !options.Silent {
		gologger.Info().Msgf("Enumerating TLS Ciphers in %s mode", options.ScanMode)
	}

	return runner, nil
}

// Close closes the runner releasing resources
// checkVersion asks the update service for the current release. When the scan
// runs behind -proxy the request leaves through the proxy client, and the
// package-wide client is put back as soon as the check returns rather than when
// New returns, so nothing later in New leaves through it.
func checkVersion(proxyClient *http.Client, verbose bool) {
	withUpdateClient(proxyClient, func() {
		latestVersion, err := updateutils.GetToolVersionCallback("tlsx", version)()
		if err != nil {
			if verbose {
				gologger.Error().Msgf("tlsx version check failed: %v", err.Error())
			}
			return
		}
		gologger.Info().Msgf("Current tlsx version %v %v", version, updateutils.GetVersionDescription(version, latestVersion))
	})
}

// withUpdateClient runs fn with the package-wide update client routed through
// proxyClient, and puts the previous client back as soon as fn returns. The
// client is package-wide, so the swap is kept to the work that needs it instead
// of lasting until the caller returns.
func withUpdateClient(proxyClient *http.Client, fn func()) {
	if proxyClient == nil {
		fn()
		return
	}
	previous := updateutils.DefaultHttpClient
	updateutils.DefaultHttpClient = &http.Client{
		Timeout:   updateutils.VersionCheckTimeout,
		Transport: proxyClient.Transport,
	}
	defer func() { updateutils.DefaultHttpClient = previous }()
	fn()
}

// uploadCloser is the part of the PDCP upload writer the runner uses when it
// closes: the uploads have to finish before the proxied client releases its
// connections.
type uploadCloser interface {
	Close()
	GetWriterCallback() func(*clients.Response)
}

func (r *Runner) Close() error {
	_ = r.outputWriter.Close()

	// Close PDCP writer if enabled
	if r.pdcpWriter != nil {
		r.pdcpWriter.Close()
	}

	// Handle dashboard-upload flag for file uploads
	if r.options.DashboardUpload != "" {
		handler := pdcpauth.PDCPCredHandler{}
		creds, err := handler.GetCreds()
		if err != nil {
			gologger.Warning().Msgf("Could not get PDCP credentials for file upload: %s", err)
		} else {
			ctx := context.Background()
			pdcpWriter, err := pdcp.NewUploadWriterCallback(ctx, creds, r.proxyClient)
			if err != nil {
				gologger.Warning().Msgf("Could not initialize PDCP upload writer for file: %s", err)
			} else {
				if r.options.PDCPAssetID != "" {
					if err := pdcpWriter.SetAssetID(r.options.PDCPAssetID); err != nil {
						gologger.Warning().Msgf("Invalid asset ID: %s", err)
					}
				}
				if r.options.PDCPAssetName != "" {
					pdcpWriter.SetAssetGroupName(r.options.PDCPAssetName)
				}
				if r.options.PDCPTeamID != "" {
					pdcpWriter.SetTeamID(r.options.PDCPTeamID)
				}

				// Read file and upload line by line
				file, err := os.Open(r.options.DashboardUpload)
				if err != nil {
					gologger.Warning().Msgf("Could not open file for upload: %s", err)
				} else {
					defer file.Close() //nolint:errcheck
					scanner := bufio.NewScanner(file)
					callback := pdcpWriter.GetWriterCallback()
					for scanner.Scan() {
						line := scanner.Bytes()
						var resp clients.Response
						if err := json.Unmarshal(line, &resp); err == nil {
							callback(&resp)
						}
					}
					pdcpWriter.Close()
				}
			}
		}
	}

	// The uploads above are the last work that can open a connection through the
	// proxied client, so its idle connections are released once they are done,
	// together with the dialer's caches.
	if r.proxyClient != nil {
		r.proxyClient.CloseIdleConnections()
	}
	r.fastDialer.Close()
	return nil
}

type taskInput struct {
	host string
	ip   string
	port string
	sni  string
}

func (t taskInput) Address() string {
	return net.JoinHostPort(t.host, t.port)
}

// Execute executes the main data collection loop
func (r *Runner) Execute() error {
	// Handle CT logs streaming mode
	if r.options.CTLogs {
		return r.executeCTLogsMode()
	}

	if r.options.Concurrency <= 0 {
		r.options.Concurrency = 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create the worker goroutines for processing
	inputs := make(chan taskInput, r.options.Concurrency)
	wg := &sync.WaitGroup{}

	for i := 0; i < r.options.Concurrency; i++ {
		wg.Add(1)
		go r.processInputElementWorker(ctx, inputs, wg)
	}
	// Queue inputs. A list that cannot be read to the end still leaves the
	// targets read before the failure to scan, so the error is kept and
	// returned once the workers are done.
	queueErr := r.normalizeAndQueueInputs(inputs)

	close(inputs)
	wg.Wait()

	// Print the stats if auto fallback mode is used
	if r.options.ScanMode == "auto" {
		gologger.Info().Msgf("Connections made using crypto/tls: %d, zcrypto/tls: %d, openssl: %d", stats.LoadCryptoTLSConnections(), stats.LoadZcryptoTLSConnections(), stats.LoadOpensslTLSConnections())
	}

	if queueErr != nil {
		return errkit.Wrap(queueErr, "could not read the input list")
	}
	return nil
}

// executeCTLogsMode executes CT logs streaming mode
func (r *Runner) executeCTLogsMode() error {
	gologger.Info().Msg("Starting Certificate Transparency logs streaming mode…")

	// Build functional options for ctlogs service
	var svcOpts []ctlogs.ServiceOption

	// Verbosity & certificate inclusion follow existing flags
	svcOpts = append(svcOpts, ctlogs.WithVerbose(r.options.Verbose))
	if r.options.Cert {
		svcOpts = append(svcOpts, ctlogs.WithCert(true))
	}

	// Start mode handling
	if r.options.CTLBeginning {
		svcOpts = append(svcOpts, ctlogs.WithStartBeginning())
	} else if len(r.options.CTLIndex) > 0 {
		custom := make(map[string]uint64)
		for _, item := range r.options.CTLIndex {
			parts := strings.SplitN(item, "=", 2)
			if len(parts) != 2 {
				gologger.Warning().Msgf("invalid --ctl-index entry %q (expected <sourceID>=<index>, e.g. google_xenon2025h2=12345)", item)
				continue
			}
			idx, err := strconv.ParseUint(parts[1], 10, 64)
			if err != nil {
				gologger.Warning().Msgf("invalid index in --ctl-index entry %q: %v", item, err)
				continue
			}
			key := strings.ToLower(parts[0])
			custom[key] = idx
		}
		if len(custom) > 0 {
			svcOpts = append(svcOpts, ctlogs.WithCustomStartIndices(custom))
		}
	}

	// Callback adapter converts ctlogs.EntryMeta + raw cert into tlsx Response
	callback := func(meta ctlogs.EntryMeta, raw []byte, duplicate bool) {
		// Skip duplicates to preserve historical CLI behaviour
		if duplicate {
			return
		}

		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			if r.options.Verbose {
				gologger.Warning().Msgf("failed to parse certificate: %v", err)
			}
			return
		}

		// Display CT log progress information in verbose mode
		if r.options.Verbose {
			progressPercent := float64(meta.Index) / float64(meta.TreeSize) * 100
			gologger.Info().Msgf("[CT] %s: Index %d/%d (%.1f%%), Lag: %d, URL: %s",
				meta.SourceDesc, meta.Index, meta.TreeSize, progressPercent, meta.Lag, meta.LogURL)
		}

		resp := ctlogs.ConvertCertificateToResponseWithMeta(cert, meta.SourceDesc, r.options.Cert, &meta)
		if resp == nil {
			return
		}

		// Enhance response with CT log metadata
		if resp.CTLogSource == "" {
			resp.CTLogSource = meta.SourceID
		}

		if err := r.outputWriter.Write(resp); err != nil {
			gologger.Warning().Msgf("Could not write CT log output: %s", err)
		}

		// Send to PDCP if enabled
		if r.pdcpWriter != nil {
			callback := r.pdcpWriter.GetWriterCallback()
			callback(resp)
		}
	}

	svcOpts = append(svcOpts, ctlogs.WithCallback(callback))

	ctService, err := ctlogs.New(svcOpts...)
	if err != nil {
		return errkit.Wrap(err, "could not create CT logs service")
	}

	// Start streaming
	ctService.Start()
	defer ctService.Stop()

	// Block indefinitely (until SIGINT/SIGTERM) as streaming is async.
	select {}
}

// processInputElementWorker processes an element from input
func (r *Runner) processInputElementWorker(ctx context.Context, inputs chan taskInput, wg *sync.WaitGroup) {
	defer wg.Done()

	tlsxService, err := tlsx.New(r.options)
	if err != nil {
		gologger.Fatal().Msgf("could not create tlsx client: %s", err)
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case task, ok := <-inputs:
			if !ok {
				return
			}
			if r.options.Delay != "" {
				duration, err := time.ParseDuration(r.options.Delay)
				if err != nil {
					gologger.Error().Msgf("error parsing delay %s: %s", r.options.Delay, err)
				}
				time.Sleep(duration)
			}
			if r.options.Verbose {
				gologger.Info().Msgf("Processing input %s:%s", task.host, task.port)
			}

			if task.sni == "" {
				task.sni = r.reversePtrSNI(task.host)
			}

			response, err := tlsxService.ConnectWithOptions(task.host, task.ip, task.port, clients.ConnectOptions{SNI: task.sni})
			if err != nil {
				gologger.Warning().Msgf("Could not connect input %s: %s", task.Address(), err)
			}

			if response == nil {
				continue
			}

			if err := r.outputWriter.Write(response); err != nil {
				gologger.Warning().Msgf("Could not write output %s: %s", task.Address(), err)
				continue
			}

			// Send to PDCP if enabled
			if r.pdcpWriter != nil {
				callback := r.pdcpWriter.GetWriterCallback()
				callback(response)
			}
		}
	}
}

// reversePtrSNI returns the PTR name of an IP host to be used as SNI when
// -rev-ptr-sni is set. It returns an empty string if there is nothing to use.
func (r *Runner) reversePtrSNI(host string) string {
	// -random-sni takes precedence over the PTR name
	if r.ptrclient == nil || r.options.RandomForEmptyServerName || !iputil.IsIP(host) {
		return ""
	}
	dnsData, err := r.ptrclient.QueryOne(host)
	if err != nil || dnsData == nil || len(dnsData.PTR) == 0 {
		gologger.Debug().Msgf("Could not get PTR record for %s: %v", host, err)
		return ""
	}
	return strings.TrimSuffix(dnsData.PTR[0], ".")
}

// maxInputLineSize is the longest input line that is read whole. Machine
// generated lists of comma separated targets pass bufio's default 64 KiB
// token size; a line past this limit is reported instead of skipped.
const maxInputLineSize = 1 << 20

// inputScanBufferSize leaves room after a line of maxInputLineSize bytes for
// its line ending, which bufio must buffer to see where the line ends.
const inputScanBufferSize = maxInputLineSize + 2

// queueLines queues every non-empty line of reader as a target, and reports a
// line past maxInputLineSize rather than skipping it.
func (r *Runner) queueLines(reader io.Reader, inputs chan taskInput) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), inputScanBufferSize)
	for scanner.Scan() {
		text := scanner.Text()
		if len(text) > maxInputLineSize {
			return errkit.Newf("input line too long (%d bytes, limit %d)", len(text), maxInputLineSize)
		}
		if text != "" {
			r.processCommaSeparatedTargets(text, inputs)
		}
	}
	return scanner.Err()
}

// normalizeAndQueueInputs normalizes the inputs and queues them for execution
func (r *Runner) normalizeAndQueueInputs(inputs chan taskInput) error {
	// Process Normal Inputs
	for _, text := range r.options.Inputs {
		r.processInputItem(text, inputs)
	}

	if r.options.InputList != "" {
		file, err := os.Open(r.options.InputList)
		if err != nil {
			return errkit.Wrap(err, "could not open input file")
		}
		defer func() {
			if err := file.Close(); err != nil {
				gologger.Warning().Msgf("Failed to close input file: %v", err)
			}
		}()

		if err := r.queueLines(file, inputs); err != nil {
			return errkit.Wrap(err, "could not read input file")
		}
	}
	if r.hasStdin {
		if err := r.queueLines(os.Stdin, inputs); err != nil {
			return errkit.Wrap(err, "could not read stdin")
		}
	}
	return nil
}

// processCommaSeparatedTargets splits a line by comma and queues each non-empty target,
// matching the -u flag behaviour for comma-separated input (#859).
func (r *Runner) processCommaSeparatedTargets(text string, inputs chan taskInput) {
	for _, item := range strings.Split(text, ",") {
		if item = strings.TrimSpace(item); item != "" {
			r.processInputItem(item, inputs)
		}
	}
}

// resolveFQDN resolves a FQDN and returns the IP addresses
func (r *Runner) resolveFQDN(target string) ([]string, error) {
	// If the host is a Domain, then perform resolution and discover all IP
	// addresses for a given host. Else use that host
	var hostIPs []string
	if !iputil.IsIP(target) {
		dnsData, err := r.dnsclient.QueryMultiple(target)
		if err != nil || dnsData == nil {
			gologger.Warning().Msgf("Could not get IP for host: %s\n", target)
			return nil, err
		}
		if len(r.options.IPVersion) > 0 {
			if sliceutil.Contains(r.options.IPVersion, "4") {
				hostIPs = append(hostIPs, dnsData.A...)
			}
			if sliceutil.Contains(r.options.IPVersion, "6") {
				hostIPs = append(hostIPs, dnsData.AAAA...)
			}
		} else {
			hostIPs = append(hostIPs, dnsData.A...)
		}
	} else {
		hostIPs = append(hostIPs, target)
	}
	return hostIPs, nil
}

// processInputItem processes a single input item
func (r *Runner) processInputItem(input string, inputs chan taskInput) {
	input = strings.TrimSpace(input)
	// AS Input
	if asn.IsASN(input) {
		r.processInputASN(input, inputs)
		return
	}
	// CIDR input
	if _, ipRange, _ := net.ParseCIDR(input); ipRange != nil {
		r.processInputCIDR(input, inputs)
		return
	}
	if r.options.ScanAllIPs || len(r.options.IPVersion) > 0 {
		r.processInputForMultipleIPs(input, inputs)
		return
	}
	// Normal input
	host, customPort := r.getHostPortFromInput(input)
	if host == "" {
		gologger.Warning().Msgf("Skipping input %q: could not find a host\n", input)
		return
	}
	if customPort == "" {
		for _, port := range r.options.Ports {
			r.processInputItemWithSni(taskInput{host: host, port: port}, inputs)
		}
	} else {
		r.processInputItemWithSni(taskInput{host: host, port: customPort}, inputs)
	}
}

func (r *Runner) processInputItemWithSni(task taskInput, inputs chan taskInput) {
	if len(r.options.ServerName) > 0 {
		for _, serverName := range r.options.ServerName {
			task.sni = serverName
			inputs <- task
		}
	} else {
		inputs <- task
	}
}

// getHostPortFromInput returns host and optionally port from input.
// If no ports are found, port field is left blank and user specified ports
// are used.
func (r *Runner) getHostPortFromInput(input string) (string, string) {
	input = strings.TrimSpace(input)
	host := input

	if !strings.Contains(input, "://") {
		// drop a path, query or fragment written after a bare host or host:port
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
	}
	if strings.Contains(input, "://") {
		if parsed, err := url.Parse(input); err != nil {
			return "", ""
		} else {
			host = parsed.Host
		}
	}
	if strings.Contains(host, ":") {
		if host, port, err := net.SplitHostPort(host); err == nil {
			return host, port
		}
		// IPv6 address without a port, either bare or in brackets
		if ip := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"); iputil.IsIPv6(ip) {
			return ip, ""
		}
		return "", ""
	}
	return host, ""
}

// processInputASN processes a single ASN input
func (r *Runner) processInputASN(input string, inputs chan taskInput) {
	ips, err := asn.GetIPAddressesAsStream(input)
	if err != nil {
		gologger.Error().Msgf("Could not get IP addresses for %s: %s", input, err)
		return
	}
	for ip := range ips {
		for _, port := range r.options.Ports {
			r.processInputItemWithSni(taskInput{host: ip, port: port}, inputs)
		}
	}
}

// processInputCIDR processes a single ASN input
func (r *Runner) processInputCIDR(input string, inputs chan taskInput) {
	cidrInputs, err := mapcidr.IPAddressesAsStream(input)
	if err != nil {
		gologger.Error().Msgf("Could not parse cidr %s: %s", input, err)
		return
	}
	for cidr := range cidrInputs {
		for _, port := range r.options.Ports {
			r.processInputItemWithSni(taskInput{host: cidr, port: port}, inputs)
		}
	}
}

// processInputForMultipleIPs processes single input if scanall and IPVersion flag is passed
func (r *Runner) processInputForMultipleIPs(input string, inputs chan taskInput) {
	host, customPort := r.getHostPortFromInput(input)
	if host == "" {
		gologger.Warning().Msgf("Skipping input %q: could not find a host\n", input)
		return
	}
	// If the host is a Domain, then perform resolution and discover all IP's
	ipList, err := r.resolveFQDN(host)
	if err != nil {
		gologger.Warning().Msgf("Could not resolve %s: %s", host, err)
		return
	}
	for _, ip := range ipList {
		if customPort == "" {
			for _, port := range r.options.Ports {
				r.processInputItemWithSni(taskInput{host: host, ip: ip, port: port}, inputs)
			}
		} else {
			r.processInputItemWithSni(taskInput{host: host, ip: ip, port: customPort}, inputs)
		}
	}
}
