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
	StartTLS      string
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

// UsesTLS reports whether the target requires a TLS handshake (HTTPS or STARTTLS).
func (t *Target) UsesTLS() bool {
	if t == nil {
		return false
	}
	return t.Scheme == "https" || t.StartTLS != ""
}

// IsHTTP reports whether the target speaks HTTP/HTTPS rather than a STARTTLS protocol.
func (t *Target) IsHTTP() bool {
	if t == nil {
		return false
	}
	return (t.Scheme == "http" || t.Scheme == "https") && t.StartTLS == ""
}

// Parse normalizes a URL, host, host:port, IPv4, or IPv6 literal into a Target.
func Parse(raw, sniOverride string) (*Target, error) {
	return ParseWithStartTLS(raw, sniOverride, "")
}

// ParseWithStartTLS normalizes a target input and validates any STARTTLS protocol selection.
func ParseWithStartTLS(raw, sniOverride, startTLSOverride string) (*Target, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("target URL or host cannot be empty")
	}
	safeRaw := redactRawTarget(trimmed)
	for _, r := range trimmed {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return nil, fmt.Errorf("target %q contains whitespace or control characters", safeRaw)
		}
	}

	normStartTLS, err := normalizeStartTLS(startTLSOverride)
	if err != nil {
		return nil, err
	}

	normalized, assumed, err := normalizeInput(trimmed)
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q", safeRaw)
	}

	scheme := normalizeScheme(u.Scheme)
	if !isSupportedScheme(scheme) {
		return nil, fmt.Errorf("unsupported URL scheme %q (expected http, https, smtp, imap, postgres, or postgresql)", redact.SanitizeTerminal(u.Scheme))
	}

	var startTLS string
	if isStartTLSScheme(scheme) {
		if normStartTLS != "" && normStartTLS != "auto" && normStartTLS != scheme {
			return nil, fmt.Errorf("conflicting target scheme %q and --starttls %q", scheme, normStartTLS)
		}
		startTLS = scheme
	} else if !assumed {
		if normStartTLS != "" && normStartTLS != "auto" {
			return nil, fmt.Errorf("conflicting target scheme %q and --starttls %q", scheme, normStartTLS)
		}
	} else if normStartTLS != "" && normStartTLS != "auto" {
		scheme = normStartTLS
		startTLS = normStartTLS
	}

	host := unescapeZoneHost(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("target %q is missing a host", safeRaw)
	}

	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q in target %q (must be 1-65535)", redact.SanitizeTerminal(port), safeRaw)
		}
	} else {
		port = defaultPortForScheme(scheme)
	}

	if normStartTLS == "auto" && startTLS == "" {
		if inferred := inferStartTLSByPort(port); inferred != "" {
			startTLS = inferred
			if assumed {
				scheme = inferred
			}
		}
	}
	u.Scheme = scheme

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
	if sni == "" && !isIP && (scheme == "https" || startTLS != "") {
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
		Raw:           safeRaw,
		URL:           fullURL,
		RedactedURL:   redactedURL,
		Scheme:        scheme,
		StartTLS:      startTLS,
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

func normalizeScheme(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "postgresql" {
		return "postgres"
	}
	return s
}

func isSupportedScheme(scheme string) bool {
	switch scheme {
	case "http", "https", "smtp", "imap", "postgres":
		return true
	default:
		return false
	}
}

func isStartTLSScheme(scheme string) bool {
	switch scheme {
	case "smtp", "imap", "postgres":
		return true
	default:
		return false
	}
}

func normalizeStartTLS(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "auto", "smtp", "imap", "postgres":
		return s, nil
	case "postgresql":
		return "postgres", nil
	default:
		return "", fmt.Errorf("unsupported --starttls protocol %q (expected auto, smtp, imap, or postgres)", raw)
	}
}

func defaultPortForScheme(scheme string) string {
	switch scheme {
	case "http":
		return "80"
	case "smtp":
		return "587"
	case "imap":
		return "143"
	case "postgres":
		return "5432"
	default:
		return "443"
	}
}

func inferStartTLSByPort(port string) string {
	switch port {
	case "25", "587":
		return "smtp"
	case "143":
		return "imap"
	case "5432":
		return "postgres"
	default:
		return ""
	}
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
			return "", false, fmt.Errorf("unclosed IPv6 bracket in %q", redactRawTarget(s))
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

func redactRawTarget(raw string) string {
	redacted, _ := redact.URL(redact.SanitizeTerminal(raw))
	return redacted
}
