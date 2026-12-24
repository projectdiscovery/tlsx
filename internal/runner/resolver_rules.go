package runner

import (
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"

	stringsutil "github.com/projectdiscovery/utils/strings"
)

// resolverFileExtensions are the extensions a resolvers list is written with.
// The flag expands a value that names an existing file, so a value carrying
// one of these that reached this point is a file that could not be read rather
// than a host name.
var resolverFileExtensions = map[string]struct{}{
	".txt":  {},
	".lst":  {},
	".list": {},
	".csv":  {},
	".conf": {},
	".yml":  {},
	".yaml": {},
}

// normalizeResolverEntry trims whitespace and drops comments from a resolver
// entry. The flag reads resolver files as raw lines, so comment and padded
// entries from a list file reach validation unchanged.
func normalizeResolverEntry(resolver string) string {
	return stringsutil.NormalizeWithOptions(resolver, stringsutil.NormalizeOptions{
		StripComments: true,
		TrimSpaces:    true,
	})
}

// isHashedResolverFilePath reports whether an entry is a list file path whose
// name has a '#': a single token that is not a comment line, which comment
// stripping would otherwise cut down to a host name.
func isHashedResolverFilePath(entry string) bool {
	raw := strings.TrimSpace(entry)
	return !strings.HasPrefix(raw, "#") && strings.Contains(raw, "#") &&
		!strings.ContainsAny(raw, " \t") && isResolverFilePath(raw)
}

// isValidResolver reports whether resolver names a DNS server tlsx can query.
//
// The value reaches retryabledns, which accepts an optional udp:, tcp:, dot:
// or doh: transport prefix, an ip or host with an optional port (53, or 853
// for dot), a bracketed ipv6 address with or without a port, and for doh: a
// URL with an optional :get, :post or :jsonapi suffix. A value that is none of
// these is a resolvers file the flag could not read, or a typo.
func isValidResolver(resolver string) bool {
	if resolver == "" {
		return false
	}
	value := resolver
	if len(value) >= 4 && value[3] == ':' {
		switch value[:3] {
		case "udp", "tcp", "dot":
			value = value[4:]
		case "doh":
			return isValidDohResolver(value[4:])
		}
	}
	if value == "" || strings.ContainsAny(value, `/\`) {
		return false
	}
	// a bracketed address is an ipv6 resolver on its own, on the default port
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		addr, err := netip.ParseAddr(value[1 : len(value)-1])
		return err == nil && addr.Is6()
	}
	// a name without a port is queried on the default port, as it is with one,
	// so a single label such as a container or hosts file name is a resolver
	if isValidResolverHost(value) {
		return true
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return false
	}
	return isValidPort(port) && isValidResolverHost(host)
}

// isValidDohResolver reports whether value is the URL of a doh resolver, with
// the optional suffix that selects how the query is sent.
func isValidDohResolver(value string) bool {
	value = stringsutil.TrimSuffixAny(value, ":get", ":post", ":jsonapi")
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return false
	}
	// a port the http client cannot dial is not a resolver either
	if port := parsed.Port(); port != "" && !isValidPort(port) {
		return false
	}
	return true
}

// isValidResolverHost reports whether host is an address, a scoped ipv6
// address, or a name a DNS query can be sent to.
func isValidResolverHost(host string) bool {
	// netip parses a zone on an ipv6 address and refuses one on an ipv4
	// address, which no resolver can dial
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

// isResolverFilePath reports whether a -r value is a path the flag could not
// read: a resolver never carries a path separator, unless it is the URL of a
// doh resolver, and a list file is named with a list extension. A transport
// prefix names the endpoint that follows it, so a prefixed value is never a
// path itself.
func isResolverFilePath(value string) bool {
	if strings.HasPrefix(value, "doh:") {
		return false
	}
	for _, prefix := range []string{"udp:", "tcp:", "dot:"} {
		if strings.HasPrefix(value, prefix) {
			return false
		}
	}
	if strings.ContainsAny(value, `/\`) {
		return true
	}
	// an address carries no file name, even when its zone looks like one
	if _, err := netip.ParseAddr(value); err == nil {
		return false
	}
	_, ok := resolverFileExtensions[strings.ToLower(filepath.Ext(value))]
	return ok
}
