package target

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		sni         string
		wantScheme  string
		wantHost    string
		wantPort    string
		wantHP      string
		wantSNI     string
		wantIsIP    bool
		wantIPVer   int
		wantAssumed bool
		wantErr     bool
	}{
		{
			name:        "bare host assumes https 443",
			raw:         "example.com",
			wantScheme:  "https",
			wantHost:    "example.com",
			wantPort:    "443",
			wantHP:      "example.com:443",
			wantSNI:     "example.com",
			wantAssumed: true,
		},
		{
			name:        "host with custom port assumes https",
			raw:         "api.internal:8443/v1/ping",
			wantScheme:  "https",
			wantHost:    "api.internal",
			wantPort:    "8443",
			wantHP:      "api.internal:8443",
			wantSNI:     "api.internal",
			wantAssumed: true,
		},
		{
			name:        "host with port 80 assumes http",
			raw:         "localhost:80/health",
			wantScheme:  "http",
			wantHost:    "localhost",
			wantPort:    "80",
			wantHP:      "localhost:80",
			wantSNI:     "",
			wantAssumed: true,
		},
		{
			name:        "explicit http url",
			raw:         "http://127.0.0.1:8080/status",
			wantScheme:  "http",
			wantHost:    "127.0.0.1",
			wantPort:    "8080",
			wantHP:      "127.0.0.1:8080",
			wantSNI:     "",
			wantIsIP:    true,
			wantIPVer:   4,
			wantAssumed: false,
		},
		{
			name:        "bare ipv6 literal",
			raw:         "::1",
			wantScheme:  "https",
			wantHost:    "::1",
			wantPort:    "443",
			wantHP:      "[::1]:443",
			wantSNI:     "",
			wantIsIP:    true,
			wantIPVer:   6,
			wantAssumed: true,
		},
		{
			name:        "bracketed ipv6 with port",
			raw:         "[::1]:8443/health",
			wantScheme:  "https",
			wantHost:    "::1",
			wantPort:    "8443",
			wantHP:      "[::1]:8443",
			wantSNI:     "",
			wantIsIP:    true,
			wantIPVer:   6,
			wantAssumed: true,
		},
		{
			name:        "bracketed ipv6 with port 80",
			raw:         "[::1]:80/health",
			wantScheme:  "http",
			wantHost:    "::1",
			wantPort:    "80",
			wantHP:      "[::1]:80",
			wantSNI:     "",
			wantIsIP:    true,
			wantIPVer:   6,
			wantAssumed: true,
		},
		{
			name:        "ipv6 link-local with zone id",
			raw:         "https://[fe80::1%25eth0]:443/",
			wantScheme:  "https",
			wantHost:    "fe80::1%eth0",
			wantPort:    "443",
			wantHP:      "[fe80::1%eth0]:443",
			wantSNI:     "",
			wantIsIP:    true,
			wantIPVer:   6,
			wantAssumed: false,
		},
		{
			name:        "ip target with explicit sni override",
			raw:         "https://127.0.0.1:8443",
			sni:         "service.internal",
			wantScheme:  "https",
			wantHost:    "127.0.0.1",
			wantPort:    "8443",
			wantHP:      "127.0.0.1:8443",
			wantSNI:     "service.internal",
			wantIsIP:    true,
			wantIPVer:   4,
			wantAssumed: false,
		},
		{name: "empty", raw: "", wantErr: true},
		{name: "whitespace", raw: "   ", wantErr: true},
		{name: "internal space", raw: "https://example.com /foo", wantErr: true},
		{name: "unsupported scheme", raw: "ftp://example.com", wantErr: true},
		{name: "invalid port high", raw: "https://example.com:99999", wantErr: true},
		{name: "invalid port zero", raw: "https://example.com:0", wantErr: true},
		{name: "missing host", raw: "https:///path", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.raw, tc.sni)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Parse(%q) expected error, got %+v", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.raw, err)
			}
			if got.Scheme != tc.wantScheme {
				t.Errorf("Scheme = %q, want %q", got.Scheme, tc.wantScheme)
			}
			if got.Host != tc.wantHost {
				t.Errorf("Host = %q, want %q", got.Host, tc.wantHost)
			}
			if got.Port != tc.wantPort {
				t.Errorf("Port = %q, want %q", got.Port, tc.wantPort)
			}
			if got.HostPort != tc.wantHP {
				t.Errorf("HostPort = %q, want %q", got.HostPort, tc.wantHP)
			}
			if got.SNI != tc.wantSNI {
				t.Errorf("SNI = %q, want %q", got.SNI, tc.wantSNI)
			}
			if got.IsIP != tc.wantIsIP || got.IPVersion != tc.wantIPVer {
				t.Errorf("IsIP/Ver = (%v, %d), want (%v, %d)", got.IsIP, got.IPVersion, tc.wantIsIP, tc.wantIPVer)
			}
			if got.SchemeAssumed != tc.wantAssumed {
				t.Errorf("SchemeAssumed = %v, want %v", got.SchemeAssumed, tc.wantAssumed)
			}
		})
	}
}

func TestParseRedactsURLCredentials(t *testing.T) {
	got, err := Parse("https://user:secretpass@example.com/auth?token=tok999&page=1", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(got.RedactedURL, "secretpass") || strings.Contains(got.RedactedURL, "tok999") {
		t.Fatalf("RedactedURL leaked secrets: %q", got.RedactedURL)
	}
	if !strings.Contains(got.RedactedURL, "[REDACTED]") {
		t.Fatalf("RedactedURL missing placeholder: %q", got.RedactedURL)
	}
}
