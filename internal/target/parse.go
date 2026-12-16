// Package target normalizes URL, host, port, and IPv6 inputs for diagnostic probing.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/GBerghoff/whyhttps/internal/redact"
)

// Target holds the normalized connection and request target derived from user input.
type Target struct {
	Raw           string
	URL           string
	RedactedURL   string
	Scheme        string
	Host          string
	Port          string
	HostPort      string
	Path          string
	SNI           string
	IsIP          bool
	IPVersion     int
	SchemeAssumed bool
	RawURL        *url.URL
}

// Parse normalizes a URL, host, host:port, IPv4, or IPv6 literal into a Target.
func Parse(raw, sniOverride string) (*Target, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("target URL or host cannot be empty")
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return nil, fmt.Errorf("target %q contains whitespace or control characters", raw)
		}
	}

	normalized, assumed, err := normalizeInput(trimmed)
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", raw, err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (expected http or https)", u.Scheme)
	}
	u.Scheme = scheme

	host := unescapeZoneHost(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("target %q is missing a host", raw)
	}

	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q in target %q (must be 1-65535)", port, raw)
		}
	} else {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}

	isIP := false
	ipVersion := 0
	if addr, err := netip.ParseAddr(host); err == nil {
		isIP = true
		if addr.Is4() {
			ipVersion = 4
		} else {
			ipVersion = 6
		}
	}

	sni := strings.TrimSpace(sniOverride)
	if sni == "" && !isIP && scheme == "https" {
		sni = host
	}

	reqPath := u.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	if u.RawQuery != "" {
		reqPath += "?" + u.RawQuery
	}

	fullURL := u.String()
	redactedURL, _ := redact.URL(fullURL)

	return &Target{
		Raw:           raw,
		URL:           fullURL,
		RedactedURL:   redactedURL,
		Scheme:        scheme,
		Host:          host,
		Port:          port,
		HostPort:      net.JoinHostPort(host, port),
		Path:          reqPath,
		SNI:           sni,
		IsIP:          isIP,
		IPVersion:     ipVersion,
		SchemeAssumed: assumed,
		RawURL:        u,
	}, nil
}

func normalizeInput(s string) (string, bool, error) {
	if strings.HasPrefix(s, "//") {
		return "", false, fmt.Errorf("target %q is missing a URL scheme", s)
	}

	// Handle bare IPv6 literals like "::1" or "fe80::1%eth0".
	if addr, err := netip.ParseAddr(s); err == nil && addr.Is6() {
		return "https://[" + escapeZoneForURL(addr.String()) + "]", true, nil
	}

	if strings.Contains(s, "://") {
		return escapeBracketZoneInURL(s), false, nil
	}

	// Bracketed IPv6 without scheme, e.g. "[::1]:8443/health" or "[fe80::1%eth0]".
	if strings.HasPrefix(s, "[") {
		s = escapeBracketZoneInURL(s)
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx < 0 {
			return "", false, fmt.Errorf("unclosed IPv6 bracket in %q", s)
		}
		after := s[closeIdx+1:]
		scheme := "https://"
		if hasPort80Prefix(after) {
			scheme = "http://"
		}
		return scheme + s, true, nil
	}

	// Host[:port][/path] without scheme.
	authority := s
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		authority = s[:idx]
	}
	scheme := "https://"
	if strings.HasSuffix(authority, ":80") {
		scheme = "http://"
	}
	return scheme + s, true, nil
}

func hasPort80Prefix(afterBracket string) bool {
	if !strings.HasPrefix(afterBracket, ":80") {
		return false
	}
	rest := afterBracket[3:]
	return rest == "" || rest[0] == '/' || rest[0] == '?' || rest[0] == '#'
}

func escapeZoneForURL(host string) string {
	idx := strings.IndexByte(host, '%')
	if idx < 0 {
		return host
	}
	if strings.HasPrefix(host[idx:], "%25") {
		return host
	}
	return host[:idx] + "%25" + host[idx+1:]
}

func escapeBracketZoneInURL(s string) string {
	openIdx := strings.IndexByte(s, '[')
	if openIdx < 0 {
		return s
	}
	closeIdx := strings.IndexByte(s[openIdx:], ']')
	if closeIdx < 0 {
		return s
	}
	closeIdx += openIdx
	inner := s[openIdx+1 : closeIdx]
	escaped := escapeZoneForURL(inner)
	if escaped == inner {
		return s
	}
	return s[:openIdx+1] + escaped + s[closeIdx:]
}

func unescapeZoneHost(host string) string {
	if !strings.Contains(host, "%25") {
		return host
	}
	return strings.ReplaceAll(host, "%25", "%")
}
