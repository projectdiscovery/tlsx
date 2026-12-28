package output

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	jsoniter "github.com/json-iterator/go"
	"github.com/logrusorgru/aurora"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	"github.com/projectdiscovery/utils/errkit" //nolint
	mapsutil "github.com/projectdiscovery/utils/maps"
	"golang.org/x/exp/maps"
)

var (
	// when unique domains are displayed with `-dns` flag. tlsx json/struct already
	// contains unique domains for each certificate
	// globalDedupe is meant to be used when running in cli mode with multiple inputs
	// ex: google.com and youtube.com may have same wildcard certificate or some overlapping domains
	globalDedupe = mapsutil.NewSyncLockMap[string, struct{}]()
)

// Writer is an interface which writes output to somewhere for katana events.
type Writer interface {
	// Close closes the output writer interface
	Close() error
	// Write writes the event to file and/or screen.
	Write(*clients.Response) error
}

var decolorizerRegex = regexp.MustCompile(`\x1B\[[0-9;]*[a-zA-Z]`)

// StandardWriter is an standard output writer structure
type StandardWriter struct {
	json        bool
	aurora      aurora.Aurora
	outputFile  *fileWriter
	outputMutex *sync.Mutex

	options *clients.Options
}

// New returns a new output writer instance
func New(options *clients.Options) (Writer, error) {
	var outputFile *fileWriter
	if options.OutputFile != "" {
		output, err := newFileOutputWriter(options.OutputFile)
		if err != nil {
			return nil, errkit.Wrap(err, "could not create output file")
		}
		outputFile = output
	}
	writer := &StandardWriter{
		json:        options.JSON,
		aurora:      aurora.NewAurora(!options.NoColor),
		outputFile:  outputFile,
		outputMutex: &sync.Mutex{},
		options:     options,
	}
	return writer, nil
}

// Write writes the event to file and/or screen.
func (w *StandardWriter) Write(event *clients.Response) error {
	var data []byte
	var err error

	if w.json {
		data, err = w.formatJSON(event)
	} else {
		data, err = w.formatStandard(event)
	}
	if err != nil {
		return errkit.Wrap(err, "could not format output")
	}
	data = bytes.TrimSuffix(data, []byte("\n")) // remove last newline
	if len(data) == 0 {
		// this happens when -dns flag is used and two domains have same certificate hence deduped
		return nil
	}

	w.outputMutex.Lock()
	defer w.outputMutex.Unlock()
	_, _ = os.Stdout.Write(data)
	_, _ = os.Stdout.Write([]byte("\n"))
	if w.outputFile != nil {
		if !w.json {
			data = decolorizerRegex.ReplaceAll(data, []byte(""))
		}
		if writeErr := w.outputFile.Write(data); writeErr != nil {
			return errkit.Wrap(writeErr, "could not write to output")
		}
	}
	return nil
}

// Close closes the output writer
func (w *StandardWriter) Close() error {
	var err error
	if w.outputFile != nil {
		err = w.outputFile.Close()
	}
	return err
}

// formatJSON formats the output for json based formatting
func (w *StandardWriter) formatJSON(output *clients.Response) ([]byte, error) {
	return jsoniter.Marshal(output)
}

// maxPrintedDomains bounds the domains -dns prints for one host. A certificate
// can carry a thousand names and one line is printed for each of them, so the
// certificate would otherwise decide how much output one input line produces.
// The response keeps every domain, so the JSON output and the checks that read
// it are unchanged.
const maxPrintedDomains = 100

// domainNotice says how many domains were left out of the printed list. It is
// empty when nothing was left out. The count is of the domains this run had not
// printed before, which is what the printed list is drawn from: a name another
// host already printed is not one of them.
func domainNotice(host string, unprinted, printed int) string {
	if unprinted <= printed {
		return ""
	}
	return fmt.Sprintf("%s: certificate lists %d domains not printed before, showing the first %d", host, unprinted, printed)
}

// formatStandard formats the output for standard client formatting
func (w *StandardWriter) formatStandard(output *clients.Response) ([]byte, error) {
	if output == nil {
		return nil, errkit.New("empty certificate response")
	}

	cert := output.CertificateResponse
	// with -probe-status a failed connection is reported without a certificate
	failed := cert == nil && output.Error != ""
	if cert == nil && !failed {
		return nil, errkit.New("empty leaf certificate")
	}
	builder := &bytes.Buffer{}

	if w.options.DisplayDns {
		if failed {
			return nil, nil
		}
		// The names are sorted so the same certificate prints the same lines in
		// the same order on every run, and so the bound below always keeps the
		// same ones.
		domains := make([]string, len(cert.Domains))
		copy(domains, cert.Domains)
		sort.Strings(domains)

		// A name is recorded as printed only once it is printed: a name the
		// bound leaves out stays available to a later host that lists it, which
		// is what happened before the bound existed. The set covers the names of
		// this response, so a name repeated inside one certificate prints once.
		seen := make(map[string]struct{}, len(domains))
		kept := make([]string, 0, len(domains))
		for _, hname := range domains {
			if _, ok := seen[hname]; ok {
				continue
			}
			seen[hname] = struct{}{}
			if _, ok := globalDedupe.Get(hname); ok {
				continue
			}
			kept = append(kept, hname)
		}
		printed := kept
		if len(printed) > maxPrintedDomains {
			printed = printed[:maxPrintedDomains]
		}
		for _, hname := range printed {
			_ = globalDedupe.Set(hname, struct{}{})
			builder.WriteString(sanitizeOutputText(hname))
			builder.WriteString("\n")
		}
		if notice := domainNotice(output.Host, len(kept), len(printed)); notice != "" {
			gologger.Info().Msg(notice)
		}
		outputdata := builder.Bytes()
		return outputdata, nil
	}

	if !w.options.RespOnly {
		// JoinHostPort brackets an IPv6 host, so "2001:db8::1" on port 443 is
		// printed as "[2001:db8::1]:443" instead of the ambiguous "2001:db8::1:443".
		builder.WriteString(net.JoinHostPort(strings.Trim(output.Host, "[]"), output.Port))
		if (w.options.ScanAllIPs || len(w.options.IPVersion) > 0) && output.IP != "" {
			builder.WriteString(" (")
			builder.WriteString(output.IP)
			builder.WriteString(")")
		}
	}
	outputPrefix := builder.String()
	builder.Reset()

	if failed {
		builder.WriteString(outputPrefix)
		builder.WriteString(" [")
		builder.WriteString(w.aurora.Red("failed").String())
		builder.WriteString("]")
		if w.options.ServerName != nil {
			builder.WriteString(" [")
			builder.WriteString(w.aurora.Blue(output.ServerName).String())
			builder.WriteString("]")
		}
		return builder.Bytes(), nil
	}

	var names []string
	if w.options.SAN {
		names = append(names, cert.SubjectAN...)
	}
	if w.options.CN {
		names = append(names, cert.SubjectCN)
	}
	uniqueNames := uniqueNormalizeCertNames(names)
	for i, name := range uniqueNames {
		uniqueNames[i] = sanitizeOutputText(name)
	}
	if len(uniqueNames) > 0 {
		for _, name := range uniqueNames {
			if w.options.RespOnly {
				builder.WriteString(name)
				builder.WriteString("\n")
			} else {
				builder.WriteString(outputPrefix)
				builder.WriteString(" [")
				builder.WriteString(w.aurora.Cyan(name).String())
				builder.WriteString("]\n")
			}
		}
	}

	probeBuilder := &bytes.Buffer{}
	if !output.ProbeStatus {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Red("failed").String())
		probeBuilder.WriteString("]")
	}
	if w.options.ProbeStatus && output.ProbeStatus {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Green("success").String())
		probeBuilder.WriteString("]")
	}
	if w.options.ServerName != nil {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Blue(output.ServerName).String())
		probeBuilder.WriteString("]")
	}
	if w.options.SO && len(cert.SubjectOrg) > 0 {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.BrightYellow(sanitizeOutputText(strings.Join(cert.SubjectOrg, ","))).String())
		probeBuilder.WriteString("]")
	}
	if w.options.TLSVersion {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Blue(strings.ToUpper(output.Version)).String())
		probeBuilder.WriteString("]")
	}
	if w.options.PostQuantum && output.PostQuantum != nil {
		if output.PostQuantum.KeyExchange != "" {
			probeBuilder.WriteString(" [")
			probeBuilder.WriteString(w.aurora.Cyan("kex:" + output.PostQuantum.KeyExchange).String())
			probeBuilder.WriteString("]")
		}
		if output.PostQuantum.Certificate != "" {
			probeBuilder.WriteString(" [")
			probeBuilder.WriteString(w.aurora.Cyan("cert:" + output.PostQuantum.Certificate).String())
			probeBuilder.WriteString("]")
		}
	}
	if w.options.NegotiatedProtocol && output.ALPN != "" {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Cyan(sanitizeOutputText(output.ALPN)).String())
		probeBuilder.WriteString("]")
	}
	if w.options.Cipher {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Green(output.Cipher).String())
		probeBuilder.WriteString("]")
	}
	if w.options.Expired && cert.Expired {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Red("expired").String())
		probeBuilder.WriteString("]")
	}
	if w.options.SelfSigned && cert.SelfSigned {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Yellow("self-signed").String())
		probeBuilder.WriteString("]")
	}
	if w.options.MisMatched && cert.MisMatched {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Yellow("mismatched").String())
		probeBuilder.WriteString("]")
	}
	if w.options.Revoked && cert.Revoked {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Red("revoked").String())
		probeBuilder.WriteString("]")
	}
	if w.options.Untrusted && cert.Untrusted {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Yellow("untrusted").String())
		probeBuilder.WriteString("]")
	}
	if w.options.WildcardCertCheck && cert.WildCardCert {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Yellow("wildcard").String())
		probeBuilder.WriteString("]")
	}
	if w.options.Serial {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.BrightCyan(cert.Serial).String())
		probeBuilder.WriteString("]")
	}
	if w.options.Hash != "" {
		hashOpts := strings.Split(w.options.Hash, ",")

		for _, hash := range hashOpts {
			var value string
			probeBuilder.WriteString(" [")
			switch hash {
			case "md5":
				value = cert.FingerprintHash.MD5
			case "sha1":
				value = cert.FingerprintHash.SHA1
			case "sha256":
				value = cert.FingerprintHash.SHA256
			}
			probeBuilder.WriteString(w.aurora.BrightMagenta(value).String())
			probeBuilder.WriteString("]")
		}
	}
	if w.options.Jarm && output.JarmHash != "" {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Magenta(output.JarmHash).String())
		probeBuilder.WriteString("]")
	}

	if w.options.Ja3 && output.Ja3Hash != "" {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Magenta(output.Ja3Hash).String())
		probeBuilder.WriteString("]")
	}

	if w.options.Ja3s && output.Ja3sHash != "" {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Magenta(output.Ja3sHash).String())
		probeBuilder.WriteString("]")
	}

	if w.options.TlsGroupsEnum && len(output.GroupEnum) > 0 && !w.options.TlsCiphersEnum {
		groups := w.aurora.Magenta(strings.Join(output.GroupEnum, ",")).String()
		_, _ = fmt.Fprintf(probeBuilder, " [%v]", groups)
	}

	if !w.options.TlsCiphersEnum && w.options.TlsVersionsEnum {
		probeBuilder.WriteString(" [")
		probeBuilder.WriteString(w.aurora.Magenta(strings.Join(output.VersionEnum, ",")).String())
		probeBuilder.WriteString("]")
	}

	if probeBuilder.Len() > 0 {
		builder.WriteString(outputPrefix)
		builder.Write(probeBuilder.Bytes())
		if w.options.TlsCiphersEnum {
			builder.WriteString("\n")
		}
	} else if !w.options.SAN && !w.options.CN && !w.options.TlsCiphersEnum {
		builder.WriteString(outputPrefix)
	}

	if w.options.TlsGroupsEnum && len(output.GroupEnum) > 0 && w.options.TlsCiphersEnum {
		groups := w.aurora.Magenta(strings.Join(output.GroupEnum, ",")).String()
		// cipher enumeration prints one prefixed line per tls version
		_, _ = fmt.Fprintf(builder, "%v [%v]\n", outputPrefix, groups)
	}

	if w.options.TlsCiphersEnum {
		for _, v := range output.TlsCiphers {
			ct := v.Ciphers.ColorCode(w.aurora)
			all := []string{}
			all = append(all, ct.Insecure...)
			all = append(all, ct.Weak...)
			all = append(all, ct.Secure...)
			all = append(all, ct.Unknown...)
			if len(all) > 0 {
				builder.WriteString(outputPrefix)
				_, _ = fmt.Fprintf(builder, " [%v] [%v]\n", w.aurora.Magenta(v.Version), strings.Join(all, ","))
			}
		}
	}

	outputdata := builder.Bytes()
	return outputdata, nil
}

// sanitizeOutputText returns value as a single line that cannot end the line it
// is printed on or drive the terminal. Certificate fields and server-advertised
// values come from the target, so a newline or an escape sequence in one of them
// would let a target forge result lines and write to the terminal.
func sanitizeOutputText(value string) string {
	if value == "" {
		return value
	}
	var builder strings.Builder
	builder.Grow(len(value))
	for _, r := range value {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			builder.WriteByte(' ')
		case unicode.IsControl(r):
			builder.WriteByte(' ')
		case r == '\u2028' || r == '\u2029':
			builder.WriteByte(' ')
		case unicode.Is(unicode.Bidi_Control, r):
			builder.WriteByte(' ')
		default:
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

// uniqueNormalizeCertNames removes *. wildcards from cert alternative
// names and uniques them returning a final list.
func uniqueNormalizeCertNames(names []string) []string {
	unique := make(map[string]struct{})
	for _, value := range names {
		replaced := strings.ReplaceAll(value, "*.", "")
		unique[replaced] = struct{}{}
	}
	return maps.Keys(unique)
}
