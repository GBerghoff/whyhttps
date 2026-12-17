package probe

import (
	"net/netip"
	"net/url"
	"strings"

	"github.com/GBerghoff/whyhttps/internal/redact"
)

// ProxyDecision captures which proxy environment variables apply to a target URL.
type ProxyDecision struct {
	Active         bool
	RawURL         string
	RedactedURL    string
	ParsedURL      *url.URL
	EnvVar         string
	HadCredentials bool
	NoProxyMatched bool
	NoProxyRule    string
}

// IsSOCKS5 reports whether the selected proxy uses SOCKS5 or SOCKS5H.
func (p *ProxyDecision) IsSOCKS5() bool {
	if p == nil || p.ParsedURL == nil {
		return false
	}
	s := strings.ToLower(p.ParsedURL.Scheme)
	return s == "socks5" || s == "socks5h"
}

// IsSupportedScheme reports whether the selected proxy scheme is supported.
func (p *ProxyDecision) IsSupportedScheme() bool {
	if p == nil || p.ParsedURL == nil {
		return false
	}
	switch strings.ToLower(p.ParsedURL.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return true
	default:
		return false
	}
}

// ResolveProxy evaluates explicit --proxy or HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, and NO_PROXY without global caching.
func ResolveProxy(targetURL *url.URL, lookupEnv func(string) string, disableProxy bool, explicitProxy string) *ProxyDecision {
	decision := &ProxyDecision{}
	if disableProxy || targetURL == nil {
		return decision
	}

	rawProxy := strings.TrimSpace(explicitProxy)
	envName := ""
	if rawProxy != "" {
		envName = "--proxy"
	} else {
		if lookupEnv == nil {
			return decision
		}
		rawProxy, envName = pickProxyEnv(targetURL.Scheme, lookupEnv)
		if rawProxy == "" {
			return decision
		}

		noProxyRaw := firstNonEmptyEnv(lookupEnv, "NO_PROXY", "no_proxy")
		if matched, rule := matchNoProxy(targetURL, noProxyRaw); matched {
			redacted, hadCreds := redact.ProxyURL(rawProxy)
			decision.NoProxyMatched = true
			decision.NoProxyRule = rule
			decision.EnvVar = envName
			decision.RedactedURL = redacted
			decision.HadCredentials = hadCreds
			return decision
		}
	}

	toParse := rawProxy
	if !strings.Contains(toParse, "://") {
		toParse = "http://" + toParse
	}
	parsed, err := url.Parse(toParse)
	if err != nil {
		redacted, hadCreds := redact.ProxyURL(rawProxy)
		decision.EnvVar = envName
		decision.RedactedURL = redacted
		decision.HadCredentials = hadCreds
		return decision
	}

	parsed.Scheme = strings.ToLower(parsed.Scheme)
	redacted, hadCreds := redact.ProxyURL(rawProxy)
	decision.Active = true
	decision.RawURL = rawProxy
	decision.RedactedURL = redacted
	decision.ParsedURL = parsed
	decision.EnvVar = envName
	decision.HadCredentials = hadCreds
	return decision
}

func pickProxyEnv(scheme string, lookupEnv func(string) string) (string, string) {
	var candidates []string
	switch strings.ToLower(scheme) {
	case "https":
		candidates = []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"}
	case "http":
		candidates = []string{"HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"}
	default:
		candidates = []string{"ALL_PROXY", "all_proxy"}
	}

	for _, name := range candidates {
		if val := strings.TrimSpace(lookupEnv(name)); val != "" {
			return val, name
		}
	}
	return "", ""
}

func firstNonEmptyEnv(lookupEnv func(string) string, names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(lookupEnv(n)); v != "" {
			return v
		}
	}
	return ""
}

func matchNoProxy(targetURL *url.URL, noProxy string) (bool, string) {
	if strings.TrimSpace(noProxy) == "" || targetURL == nil {
		return false, ""
	}

	host := strings.ToLower(targetURL.Hostname())
	port := targetURL.Port()
	if port == "" {
		switch strings.ToLower(targetURL.Scheme) {
		case "http":
			port = "80"
		case "smtp":
			port = "587"
		case "imap":
			port = "143"
		case "postgres", "postgresql":
			port = "5432"
		default:
			port = "443"
		}
	}
	addr, addrErr := netip.ParseAddr(host)

	for _, rawRule := range strings.Split(noProxy, ",") {
		rule := strings.TrimSpace(rawRule)
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true, rule
		}

		if prefix, err := netip.ParsePrefix(rule); err == nil {
			if addrErr == nil && prefix.Contains(addr) {
				return true, rule
			}
			continue
		}

		ruleHost, rulePort := splitHostPortRule(rule)
		if rulePort != "" && rulePort != port {
			continue
		}

		if ruleAddr, err := netip.ParseAddr(ruleHost); err == nil && addrErr == nil {
			if ruleAddr == addr {
				return true, rule
			}
			continue
		}

		cleanRuleHost := strings.TrimPrefix(strings.ToLower(ruleHost), ".")
		if cleanRuleHost == "" {
			continue
		}
		if host == cleanRuleHost || strings.HasSuffix(host, "."+cleanRuleHost) {
			return true, rule
		}
	}
	return false, ""
}

func splitHostPortRule(rule string) (string, string) {
	if strings.HasPrefix(rule, "[") {
		if idx := strings.IndexByte(rule, ']'); idx >= 0 {
			host := rule[1:idx]
			rest := rule[idx+1:]
			if strings.HasPrefix(rest, ":") {
				return host, rest[1:]
			}
			return host, ""
		}
	}
	if strings.Count(rule, ":") == 1 {
		idx := strings.IndexByte(rule, ':')
		return rule[:idx], rule[idx+1:]
	}
	return rule, ""
}
