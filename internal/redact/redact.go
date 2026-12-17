// Package redact scrubs credentials and secrets from URLs, proxy strings, and HTTP headers.
package redact

import (
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Placeholder replaces sensitive values in rendered text and JSON output.
const Placeholder = "[REDACTED]"

var sensitiveQueryParams = map[string]struct{}{
	"access_token":         {},
	"api_key":              {},
	"apikey":               {},
	"auth":                 {},
	"auth_token":           {},
	"client_secret":        {},
	"code":                 {},
	"credential":           {},
	"credentials":          {},
	"id_token":             {},
	"jwt":                  {},
	"key":                  {},
	"passwd":               {},
	"password":             {},
	"private_key":          {},
	"refresh_token":        {},
	"secret":               {},
	"session":              {},
	"session_id":           {},
	"sig":                  {},
	"signature":            {},
	"token":                {},
	"x-amz-credential":     {},
	"x-amz-security-token": {},
	"x-amz-signature":      {},
	"x-api-key":            {},
}

var sensitiveExactHeaders = map[string]struct{}{
	"authorization":       {},
	"cookie":              {},
	"proxy-authorization": {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
	"x-csrf-token":        {},
	"x-xsrf-token":        {},
}

var sensitiveHeaderSubstrings = []string{
	"secret",
	"token",
	"password",
	"passwd",
	"credential",
	"session",
	"cookie",
	"bearer",
	"jwt",
	"api-key",
	"api_key",
	"apikey",
	"access-key",
	"access_key",
	"private-key",
	"private_key",
	"signature",
	"x-auth",
}

// URL removes userinfo credentials and sensitive query parameter values from raw.
func URL(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	if !strings.Contains(raw, "://") && strings.ContainsAny(raw, "@?") {
		redacted, changed := URL("https://" + raw)
		return strings.TrimPrefix(redacted, "https://"), changed
	}

	u, err := url.Parse(raw)
	if err != nil {
		return scrubRawUserinfo(raw)
	}

	changed := false
	hadUser := u.User != nil
	if hadUser {
		u.User = nil
		changed = true
	}

	if u.RawQuery != "" {
		scrubbedQuery, queryChanged := scrubRawQuery(u.RawQuery)
		if queryChanged {
			u.RawQuery = scrubbedQuery
			changed = true
		}
	}

	if !changed {
		return raw, false
	}

	out := u.String()
	if hadUser {
		out = insertUserPlaceholder(out)
	}
	return out, true
}

// ProxyURL removes embedded credentials from a proxy URL or host string.
func ProxyURL(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}

	if !strings.Contains(trimmed, "://") {
		if !strings.Contains(trimmed, "@") {
			return trimmed, false
		}
		redacted, changed := URL("http://" + trimmed)
		return strings.TrimPrefix(redacted, "http://"), changed
	}

	return URL(trimmed)
}

// IsSensitiveHeader reports whether an HTTP header name may hold a secret.
func IsSensitiveHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if _, ok := sensitiveExactHeaders[lower]; ok {
		return true
	}
	for _, sub := range sensitiveHeaderSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// HeaderValue returns Placeholder when name is sensitive, otherwise value.
func HeaderValue(name, value string) string {
	if IsSensitiveHeader(name) && value != "" {
		return Placeholder
	}
	return value
}

// Headers returns a copy of h with sensitive header values replaced by Placeholder
// and terminal control sequences stripped from untrusted wire strings.
func Headers(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for name, vals := range h {
		safeName := SanitizeTerminal(name)
		if IsSensitiveHeader(name) {
			out[safeName] = Placeholder
			continue
		}
		out[safeName] = SanitizeTerminal(strings.Join(vals, ", "))
	}
	return out
}

// SanitizeTerminal strips C0, DEL, and C1 terminal control characters (such as
// ANSI CSI and OSC 52 escape sequences) from untrusted network strings.
// Clean ASCII/UTF-8 strings return s without allocating.
func SanitizeTerminal(s string) string {
	needsClean := false
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && width == 1) || isTerminalControl(r) {
			needsClean = true
			break
		}
		i += width
	}
	if !needsClean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && width == 1) || isTerminalControl(r) {
			i += width
			continue
		}
		b.WriteRune(r)
		i += width
	}
	return b.String()
}

// SanitizeSlice returns a slice with terminal control characters stripped from each entry.
func SanitizeSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = SanitizeTerminal(s)
	}
	return out
}

func isTerminalControl(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}

func scrubRawQuery(rawQuery string) (string, bool) {
	parts := strings.Split(rawQuery, "&")
	changed := false
	for i, part := range parts {
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		keyRaw := part
		if eq >= 0 {
			keyRaw = part[:eq]
		}
		key, err := url.QueryUnescape(keyRaw)
		if err != nil {
			key = keyRaw
		}
		if _, sensitive := sensitiveQueryParams[strings.ToLower(strings.TrimSpace(key))]; sensitive && eq >= 0 {
			val := part[eq+1:]
			if val != "" && val != Placeholder {
				parts[i] = keyRaw + "=" + Placeholder
				changed = true
			}
		}
	}
	if !changed {
		return rawQuery, false
	}
	return strings.Join(parts, "&"), true
}

func insertUserPlaceholder(u string) string {
	if idx := strings.Index(u, "://"); idx >= 0 {
		prefix := u[:idx+3]
		rest := u[idx+3:]
		return prefix + Placeholder + "@" + rest
	}
	return Placeholder + "@" + u
}

func scrubRawUserinfo(raw string) (string, bool) {
	schemeIdx := strings.Index(raw, "://")
	start := 0
	if schemeIdx >= 0 {
		start = schemeIdx + 3
	}
	rest := raw[start:]
	slashIdx := strings.IndexAny(rest, "/?#")
	authority := rest
	suffix := ""
	if slashIdx >= 0 {
		authority = rest[:slashIdx]
		suffix = rest[slashIdx:]
	}
	atIdx := strings.LastIndexByte(authority, '@')
	if atIdx < 0 {
		return raw, false
	}
	return raw[:start] + Placeholder + "@" + authority[atIdx+1:] + suffix, true
}
