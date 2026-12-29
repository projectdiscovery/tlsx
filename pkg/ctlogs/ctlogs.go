package ctlogs

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	boom "github.com/tylertreat/BoomFilters"
)

// CTLogsService handles Certificate Transparency logs streaming
type CTLogsService struct {
	options ServiceOptions
	sources []*CTLogSource

	deduper *boom.InverseBloomFilter

	// atomic counters
	totalCert    atomic.Uint64
	duplicates   atomic.Uint64
	uniqueCert   atomic.Uint64
	backoffRetry atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// client carries each log's fetches; the log list uses listHTTPClient,
	// which has a longer timeout
	client *http.Client
}

// New constructs a CTLogsService using the supplied functional options.
//
// For the time being we also allow passing *clients.Options for legacy callers;
// this parameter will be removed in a subsequent milestone.
func New(optFns ...ServiceOption) (*CTLogsService, error) {
	// Build ServiceOptions with defaults, apply functional overrides, then
	// copy values from legacy opts for compatibility.
	opts := defaultServiceOptions()
	for _, fn := range optFns {
		fn(&opts)
	}

	ctx, cancel := context.WithCancel(context.Background())

	svc := &CTLogsService{
		options: opts,
		ctx:     ctx,
		cancel:  cancel,
		client:  newServiceHTTPClient(opts),
	}

	// Initialize inverse bloom filter for deduplication.
	svc.deduper = boom.NewInverseBloomFilter(uint(opts.DedupeSize))

	if err := svc.initializeSources(); err != nil {
		return nil, err
	}
	return svc, nil
}

var logListURL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

// initializeSources fetches and initializes CT log sources from the official Google log list
func (service *CTLogsService) initializeSources() error {
	gologger.Info().Msg("Fetching CT log list from Google...")

	listCtx, listCancel := context.WithTimeout(service.ctx, 30*time.Second)
	defer listCancel()
	req, err := http.NewRequestWithContext(listCtx, http.MethodGet, logListURL, nil)
	if err != nil {
		return fmt.Errorf("failed to build CT log list request: %w", err)
	}
	resp, err := service.listHTTPClient().Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch CT log list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return fmt.Errorf("failed to fetch CT log list: unexpected status %d", resp.StatusCode)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			gologger.Warning().Msgf("Failed to close response body: %v", err)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read CT log list: %w", err)
	}

	var logList CTLogList
	if err := json.Unmarshal(body, &logList); err != nil {
		return fmt.Errorf("failed to parse CT log list: %w", err)
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	logCount := 0

	// Create a context with timeout for initialization
	initCtx, cancel := context.WithTimeout(service.ctx, 30*time.Second)
	defer cancel()

	for _, operator := range logList.Operators {
		for _, logInfo := range operator.Logs {
			// Skip known placeholder or bogus logs (e.g., "Bogus placeholder log to unbreak misbehaving CT libraries")
			desc := strings.ToLower(logInfo.Description)
			if strings.Contains(desc, "bogus") || strings.Contains(desc, "placeholder") {
				continue
			}

			if logInfo.MMD > 86400 {
				continue
			}
			wg.Add(1)
			go service.processLogSource(initCtx, logInfo, &wg, &mu, &logCount)
		}
	}

	// Wait with timeout
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// All goroutines completed
	case <-initCtx.Done():
		// Timeout reached, continue with whatever we have
		gologger.Warning().Msg("Initialization timeout reached, continuing with available logs")
	}

	// Late goroutines must not append after this point: they check ctx under mu.
	mu.Lock()
	count := logCount
	mu.Unlock()
	gologger.Info().Msgf("Initialized %d CT log sources", count)
	return nil
}

// listHTTPClient returns the client the log list is fetched with. The list is
// one large document and its request carries a 30 second budget, which the
// per-log client's 10 second timeout would cut short.
func (s *CTLogsService) listHTTPClient() *http.Client {
	client := newServiceHTTPClient(s.options)
	client.Timeout = 30 * time.Second
	return client
}

// httpClient returns the client this service fetches with, building one from
// the service options when it was constructed without New.
func (s *CTLogsService) httpClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return newServiceHTTPClient(s.options)
}

// errBodyTooLarge reports a response body past the configured bound.
var errBodyTooLarge = errors.New("ctlogs: response body exceeds the configured bound")

// newServiceHTTPClient builds the client every per-log fetch uses: connections
// through the configured dialer, and a body that stops at the configured bound
// instead of being read whole. The log list has its own client (see
// listHTTPClient), because it is a single fetch to a different host.
func newServiceHTTPClient(options ServiceOptions) *http.Client {
	transport := &http.Transport{
		DialContext:         options.DialContext,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	if options.DialContext == nil {
		// without a scan dialer the standard transport was in use, which takes
		// the proxy from the environment; keep that
		transport.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &boundedTransport{base: transport, limit: options.MaxResponseBytes},
	}
}

// boundedTransport puts the response bound on every body the client returns.
type boundedTransport struct {
	base  http.RoundTripper
	limit int64
}

func (t *boundedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	if t.limit > 0 {
		response.Body = &boundedBody{ReadCloser: response.Body, remaining: t.limit}
	}
	return response, nil
}

// boundedBody reads at most the configured number of bytes and fails once the
// body turns out to be longer, so a log cannot make the reader hold more.
type boundedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.remaining > 0 {
		if int64(len(p)) > b.remaining {
			p = p[:b.remaining]
		}
		n, err := b.ReadCloser.Read(p)
		b.remaining -= int64(n)
		return n, err
	}
	// the bound is spent: one more byte means the body is longer than allowed
	var probe [1]byte
	n, err := b.ReadCloser.Read(probe[:])
	if n > 0 {
		return 0, errBodyTooLarge
	}
	return 0, err
}

// processLogSource handles initialization of a single CT log source.
// It is intended to run as a goroutine and will add the source to the
// service list if successful.
func (service *CTLogsService) processLogSource(ctx context.Context, logInfo CTLogInfo, wg *sync.WaitGroup, mu *sync.Mutex, logCount *int) {
	defer wg.Done()

	source, err := service.initLogSource(ctx, logInfo)
	if err != nil {
		gologger.Warning().Msgf("Skipping CT log source %s: %v", logInfo.Description, err)
		return
	}

	mu.Lock()
	defer mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	service.sources = append(service.sources, source)
	*logCount++
}

// initLogSource sets up a CTLogSource for the given logInfo respecting the
// configured StartMode and returns it.
func (service *CTLogsService) initLogSource(ctx context.Context, logInfo CTLogInfo) (*CTLogSource, error) {
	client, err := NewCTLogClient(logInfo, WithHTTPClient(service.httpClient()))
	if err == nil {
		client.retryCounter = &service.backoffRetry
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create client for %s: %w", logInfo.Description, err)
	}

	sth, err := client.GetSTH(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get STH for %s: %w", logInfo.Description, err)
	}

	// Determine starting point based on configured StartMode / custom indices
	var startSize uint64
	switch service.options.StartMode {
	case StartBeginning:
		startSize = 0
	case StartCustom:
		if idx, ok := customStartIndex(service.options.CustomStartIndices, logInfo); ok {
			startSize = idx
		} else {
			startSize = 0
		}
	case StartNow:
		fallthrough
	default:
		startSize = sth.TreeSize
	}

	if startSize > sth.TreeSize {
		startSize = sth.TreeSize
	}

	source := &CTLogSource{
		Client:     client,
		LastSize:   startSize,
		TreeSize:   sth.TreeSize, // Store initial tree size
		WindowSize: 1000,         // Process entries in chunks of 1000
	}
	return source, nil
}

// customStartIndex looks up the start index configured for a log, keyed by
// either its source ID or its URL.
func customStartIndex(indices map[string]uint64, logInfo CTLogInfo) (uint64, bool) {
	sourceID := FormatSourceID(logInfo.Description)
	logURL := strings.TrimSuffix(logInfo.URL, "/")
	for key, idx := range indices {
		if FormatSourceID(key) == sourceID || strings.EqualFold(strings.TrimSuffix(key, "/"), logURL) {
			return idx, true
		}
	}
	return 0, false
}

// Start begins streaming from all CT log sources
func (service *CTLogsService) Start() {
	gologger.Info().Msg("Starting CT logs streaming…")

	for _, source := range service.sources {
		service.wg.Add(1)
		go service.streamFromSource(source)
	}
}

// Stop stops the streaming service
func (service *CTLogsService) Stop() {
	service.cancel()
	service.wg.Wait()
}

// streamFromSource continuously streams from a single CT log source
func (service *CTLogsService) streamFromSource(source *CTLogSource) {
	defer service.wg.Done()

	// Process initial batch immediately
	if err := service.fetchNewEntries(source); err != nil {
		if service.options.Verbose {
			gologger.Error().Msgf("Error in initial fetch from %s: %v", source.Client.Info().Description, err)
		}
	}

	// Use a reasonable polling interval instead of MMD-based rate limiting
	pollInterval := service.options.PollInterval
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-service.ctx.Done():
			return
		case <-ticker.C:
			if err := service.fetchNewEntries(source); err != nil {
				if service.options.Verbose {
					gologger.Error().Msgf("Error fetching from %s: %v", source.Client.Info().Description, err)
				}
				// Continue trying even if there's an error
			}
		}
	}
}

// fetchNewEntries fetches new entries from a CT log source using sliding window
func (service *CTLogsService) fetchNewEntries(source *CTLogSource) error {
	// Get current tree size
	sth, err := source.Client.GetSTH(service.ctx)
	if err != nil {
		return fmt.Errorf("failed to get STH: %w", err)
	}

	// Update source tree size with latest STH
	source.TreeSize = sth.TreeSize

	// Calculate range to fetch (sliding window)
	start := source.LastSize
	end := start + source.WindowSize
	if end > sth.TreeSize {
		end = sth.TreeSize
	}

	if start >= end {
		return nil
	}

	// Fetch entries. A reply past the response bound is a range that asked for
	// more than the bound allows, so the window is halved until the reply fits:
	// without this the same range is asked for on every poll and the log never
	// advances. A single entry past the bound cannot be fetched at all, so it is
	// skipped and the stream moves past it instead of stopping on it.
	window := end - start
	var entries []ct.LogEntry
	for {
		var err error
		entries, err = source.Client.GetEntries(service.ctx, start, start+window-1)
		if err == nil {
			break
		}
		if !errors.Is(err, errBodyTooLarge) {
			return fmt.Errorf("failed to get entries: %w", err)
		}
		if window == 1 {
			if service.options.Verbose {
				gologger.Info().Msgf("[%s] skipping entry %d: its reply is past the %d byte response bound",
					source.Client.Info().Description, start, service.options.MaxResponseBytes)
			}
			source.LastSize = start + 1
			return nil
		}
		window /= 2
	}

	// a log may return fewer entries than requested (RFC 6962), so only move
	// forward by what we actually got; an empty page is retried next poll
	if len(entries) == 0 {
		return nil
	}
	if uint64(len(entries)) > end-start {
		entries = entries[:end-start]
	}
	end = start + uint64(len(entries))

	if service.options.Verbose {
		lag := sth.TreeSize - start
		gologger.Info().Msgf("[%s] Fetched %d entries (%d-%d), TreeSize: %d, Lag: %d",
			source.Client.Info().Description, len(entries), start, end-1, sth.TreeSize, lag)
	}

	// Process all certificates - no filtering
	for i, entry := range entries {
		if err := service.processEntry(source, &entry, start+uint64(i)); err != nil {
			if service.options.Verbose {
				gologger.Error().Msgf("Error processing entry from %s: %v", source.Client.Info().Description, err)
			}
			continue
		}
	}

	// Update last size
	source.LastSize = end

	return nil
}

// processEntry processes a single CT log entry
func (service *CTLogsService) processEntry(source *CTLogSource, entry *ct.LogEntry, index uint64) error {
	// Skip if no X509 certificate
	if entry.X509Cert == nil {
		return nil
	}

	// Convert CT certificate to standard x509 certificate
	cert, err := x509.ParseCertificate(entry.X509Cert.Raw)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Build uniqueness key and check deduper
	uniqKey := cert.Issuer.String() + cert.SerialNumber.String()
	duplicate := service.deduper.TestAndAdd([]byte(uniqKey))

	service.totalCert.Add(1)
	if duplicate {
		service.duplicates.Add(1)
	} else {
		service.uniqueCert.Add(1)
	}

	// Process all certificates - no filtering
	if duplicate && service.options.Callback == nil {
		// Skip duplicates when using legacy channel approach.
		return nil
	}

	// Invoke callback if configured.
	if service.options.Callback != nil {
		clientInfo := source.Client.Info()
		lag := source.TreeSize - index

		meta := EntryMeta{
			SourceID:       service.formatSourceID(clientInfo.Description),
			SourceDesc:     clientInfo.Description,
			LogURL:         clientInfo.URL,
			Index:          index,
			TreeSize:       source.TreeSize,
			Lag:            lag,
			CollectionTime: time.Now(),
		}

		service.options.Callback(meta, cert.Raw, duplicate)
	}

	return nil
}

// formatSourceID converts a CT log source name to an ID format
func (service *CTLogsService) formatSourceID(sourceName string) string {
	// Remove quotes and convert to lowercase with underscores
	// Example: "Google 'Xenon2025h2'" -> "google_xenon2025h2"
	id := strings.ToLower(sourceName)
	id = strings.ReplaceAll(id, "'", "")
	id = strings.ReplaceAll(id, " ", "_")
	id = strings.ReplaceAll(id, "-", "_")
	return id
}

// Stats represents a snapshot of service metrics.
type Stats struct {
	Total      uint64 `json:"total"`
	Unique     uint64 `json:"unique"`
	Duplicates uint64 `json:"duplicates"`
	Retries    uint64 `json:"retries"`
}

// GetStats atomically captures current counters.
func (service *CTLogsService) GetStats() Stats {
	return Stats{
		Total:      service.totalCert.Load(),
		Unique:     service.uniqueCert.Load(),
		Duplicates: service.duplicates.Load(),
		Retries:    service.backoffRetry.Load(),
	}
}

// ConvertCertificateToResponse converts an x509 certificate to tlsx response
// format. It is exported so callers (e.g., CLI runner) can reuse the same
// mapping logic as the service internals.
func ConvertCertificateToResponse(cert *x509.Certificate, sourceName string, includeCert bool) *clients.Response {
	return ConvertCertificateToResponseWithMeta(cert, sourceName, includeCert, nil)
}

// ConvertCertificateToResponseWithMeta converts an x509 certificate to tlsx response
// format with optional CT log metadata.
func ConvertCertificateToResponseWithMeta(cert *x509.Certificate, sourceName string, includeCert bool, meta *EntryMeta) *clients.Response {
	now := time.Now()

	// Determine host from certificate
	host := ""
	if len(cert.DNSNames) > 0 {
		host = cert.DNSNames[0]
	} else if cert.Subject.CommonName != "" {
		host = cert.Subject.CommonName
	} else if len(cert.IPAddresses) > 0 {
		host = cert.IPAddresses[0].String()
	}

	// Skip certificates without a hostname
	if host == "" {
		return nil
	}

	// Subject alternative names cover both DNS names and IP addresses.
	subjectAN := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	subjectAN = append(subjectAN, cert.DNSNames...)
	subjectAN = append(subjectAN, clients.IPAddressesToStrings(cert.IPAddresses)...)

	// Create certificate response
	signatureAlgorithm := clients.SignatureAlgorithmFromCertificate(cert.Raw)
	if signatureAlgorithm == "" {
		signatureAlgorithm = cert.SignatureAlgorithm.String()
	}
	certResp := &clients.CertificateResponse{
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		SignatureAlgorithm: signatureAlgorithm,
		SubjectDN:          cert.Subject.String(),
		SubjectCN:          cert.Subject.CommonName,
		SubjectAN:          subjectAN,
		// the scan path prints the serial as colon-separated hex, so the CT path
		// uses the same form and one certificate reads the same either way
		Serial:             clients.FormatToSerialNumber(cert.SerialNumber),
		IssuerDN:           cert.Issuer.String(),
		IssuerCN:           cert.Issuer.CommonName,
		Expired:            cert.NotAfter.Before(now),
		SelfSigned:         clients.IsSelfSigned(cert.AuthorityKeyId, cert.SubjectKeyId, cert.DNSNames),
		WildCardCert:       clients.IsWildCardCert(cert.DNSNames),
		PublicKeyAlgorithm: clients.AlgorithmName(cert.PublicKeyAlgorithm),
		PublicKeyBits:      clients.PublicKeyBits(cert.PublicKey),
	}

	// Add organization information
	if len(cert.Subject.Organization) > 0 {
		certResp.SubjectOrg = cert.Subject.Organization
	}
	if len(cert.Issuer.Organization) > 0 {
		certResp.IssuerOrg = cert.Issuer.Organization
	}

	// Add fingerprint hashes
	certResp.FingerprintHash = clients.CertificateResponseFingerprintHash{
		MD5:    clients.MD5Fingerprint(cert.Raw),
		SHA1:   clients.SHA1Fingerprint(cert.Raw),
		SHA256: clients.SHA256Fingerprint(cert.Raw),
	}

	// Add certificate in PEM format if requested
	if includeCert {
		certResp.Certificate = clients.PemEncode(cert.Raw)
	}

	// Create response
	response := &clients.Response{
		Timestamp:           &now,
		Host:                host,
		Port:                "443", // Default HTTPS port
		ProbeStatus:         true,
		CertificateResponse: certResp,
		CTLogSource:         FormatSourceID(sourceName),
	}

	// Add CT log metadata if provided
	if meta != nil {
		response.CTLogIndex = meta.Index
		response.CTLogTreeSize = meta.TreeSize
		response.CTLogLag = meta.Lag
	}

	return response
}
